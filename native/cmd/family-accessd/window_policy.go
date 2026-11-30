package main

import (
	"fmt"
	"slices"
	"time"
)

type activeSchedule struct {
	Action string `json:"action"`
	Switch string `json:"switch,omitempty"`
	Issue  string `json:"issue,omitempty"`
}

func (rule policy) hasWindowActions() bool {
	return slices.ContainsFunc(rule.Windows, func(w window) bool { return w.Action != "" })
}

func (w window) listAction() bool {
	return w.Action == "allow" || w.Action == "deny"
}

func (rule *policy) validateWindowActions(local ...map[string]localCategory) error {
	if rule.Categories != nil {
		return fmt.Errorf("请将原有设备名单转换到各时段")
	}
	const week = 7 * 24 * 60
	var claimed [week]uint8
	usesList := false
	for i := range rule.Windows {
		w := &rule.Windows[i]
		switch w.Action {
		case "block", "open":
			if len(w.Allow)+len(w.Deny) != 0 {
				return fmt.Errorf("第 %d 个时段的上网方式不使用分类名单", i+1)
			}
		case "allow":
			if len(w.Allow) == 0 {
				return fmt.Errorf("第 %d 个时段至少需要一个白名单分类", i+1)
			}
		case "deny":
			if len(w.Allow) != 0 || len(w.Deny) == 0 {
				return fmt.Errorf("第 %d 个时段只使用黑名单，且须选择分类", i+1)
			}
		default:
			return fmt.Errorf("请选择第 %d 个时段的上网方式", i+1)
		}
		usesList = usesList || w.listAction()
		for _, list := range []*[]string{&w.Allow, &w.Deny} {
			if len(*list) > len(trafficCategories)+maxLocalCategories {
				return fmt.Errorf("第 %d 个时段的分类数量无效", i+1)
			}
			for _, id := range *list {
				if !categoryExists(id, local...) {
					return fmt.Errorf("第 %d 个时段引用了不存在的分类", i+1)
				}
			}
			slices.Sort(*list)
			*list = slices.Compact(*list)
		}
		start, end := clockMinute(w.Start), clockMinute(w.End)
		if end < start {
			end += 24 * 60
		}
		for _, day := range w.Days {
			for minute := day*24*60 + start; minute < day*24*60+end; minute++ {
				slot := &claimed[minute%week]
				if *slot != 0 {
					return fmt.Errorf("第 %d 和第 %d 个时段重叠", *slot, i+1)
				}
				*slot = uint8(i + 1)
			}
		}
	}
	if !usesList || len(rule.CategoryAddresses) == 0 {
		return nil
	}
	addresses, err := validateCategoryAddresses(rule.ID, rule.CategoryAddresses)
	if err == nil {
		rule.CategoryAddresses = addresses
	}
	return err
}

func clockMinute(value string) int {
	return (int(value[0]-'0')*10+int(value[1]-'0'))*60 + int(value[3]-'0')*10 + int(value[4]-'0')
}

func (rule policy) scheduleAt(now time.Time) activeSchedule {
	if rule.Mode == "record" {
		return activeSchedule{Action: "record"}
	}
	if rule.Paused {
		return activeSchedule{Action: "pause"}
	}
	current := rule.windowAt(now)
	result := activeSchedule{Action: "outside"}
	if current != nil {
		result.Action = current.Action
	}
	var next time.Time
	for day := -1; day <= 7; day++ {
		date := now.AddDate(0, 0, day)
		for _, w := range rule.Windows {
			if !slices.Contains(w.Days, int(date.Weekday())) {
				continue
			}
			start, end := clockMinute(w.Start), clockMinute(w.End)
			if end < start {
				end += 24 * 60
			}
			for _, minute := range []int{start, end} {
				at := time.Date(date.Year(), date.Month(), date.Day()+minute/(24*60),
					(minute/60)%24, minute%60, 0, 0, date.Location())
				if at.After(now) && (next.IsZero() || at.Before(next)) && rule.windowAt(at) != current {
					next = at
				}
			}
		}
	}
	if !next.IsZero() {
		result.Switch = next.Format(time.RFC3339)
	}
	return result
}

func (rule policy) migrateWindows(shared []string) []window {
	windows := slices.Clone(rule.Windows)
	var allow []string
	deny := slices.Clone(shared)
	if rule.Categories != nil {
		allow = rule.Categories.Allow
		deny = append(deny, rule.Categories.Deny...)
	}
	slices.Sort(deny)
	deny = slices.Compact(deny)
	for i := range windows {
		windows[i].Action = "open"
		if len(allow) > 0 {
			windows[i].Action = "allow"
		} else if len(deny) > 0 {
			windows[i].Action = "deny"
		}
		windows[i].Allow = allow
		windows[i].Deny = deny
	}
	return windows
}
