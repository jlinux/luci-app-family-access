if [ -x /usr/libexec/family-access-openclash ] && /usr/libexec/family-access-openclash "$1"; then
    family_provider=/etc/openclash/rule_provider/family-access-category-rules.yaml
    if [ ! -e "$family_provider" ] && [ ! -L "$family_provider" ]; then
        ln -s ../family-access-category-rules.yaml "$family_provider"
    fi
fi

