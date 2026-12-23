
bool __thiscall
__cxxabiv1::__pointer_to_member_type_info::can_catch
          (__pointer_to_member_type_info *this,__shim_type_info *param_1,void **param_2)

{
  uint uVar1;
  char *pcVar2;
  int iVar3;
  pmf_475afb8d *ppVar4;
  void *pvVar5;
  char *pcVar6;
  bool bVar7;
  
  pcVar2 = *(char **)&param_1->field_0x8;
  if ((pcVar2 == "Dn") || (((*pcVar2 == 'D' && (pcVar2[1] == 'n')) && (pcVar2[2] == '\0')))) {
    if (((void *)this->_padding_ == (void *)0x0) ||
       (pvVar5 = __dynamic_cast((void *)this->_padding_,
                                (__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                                (__class_type_info *)&_ZTIN10__cxxabiv120__function_type_infoE,0),
       pvVar5 == (void *)0x0)) {
      ppVar4 = (pmf_475afb8d *)&null_ptr_rep;
    }
    else {
      ppVar4 = &null_ptr_rep;
    }
    *param_2 = ppVar4;
LAB_1400040f7:
    bVar7 = true;
  }
  else {
    uVar1 = (uint)this->_padding_;
    if ((uVar1 & 0x18) == 0) {
      pvVar5 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                              (__class_type_info *)&_ZTIN10__cxxabiv117__pbase_type_infoE,0);
      if (pvVar5 != (void *)0x0) {
        if ((*(byte *)((longlong)pvVar5 + 0x10) & 0x18) != 0) goto LAB_14000408f;
        pcVar6 = (char *)this->_padding_;
        if (pcVar6 == pcVar2) {
          return true;
        }
        goto LAB_1400040a2;
      }
    }
    else {
LAB_14000408f:
      if (this == (__pointer_to_member_type_info *)param_1) {
        return true;
      }
      pcVar6 = (char *)this->_padding_;
LAB_1400040a2:
      iVar3 = strcmp(pcVar6,pcVar2);
      if (iVar3 == 0) {
        return true;
      }
    }
    pvVar5 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                            (__class_type_info *)&_ZTIN10__cxxabiv129__pointer_to_member_type_infoE,
                            0);
    if (pvVar5 == (void *)0x0) {
      return false;
    }
    if (((~uVar1 & *(uint *)((longlong)pvVar5 + 0x10) & 7) == 0) &&
       ((uVar1 & ~*(uint *)((longlong)pvVar5 + 0x10) & 0x60) == 0)) {
      pcVar2 = *(char **)(this->_padding_ + 8);
      pcVar6 = *(char **)(*(longlong *)((longlong)pvVar5 + 0x18) + 8);
      if ((pcVar2 == pcVar6) || (iVar3 = strcmp(pcVar2,pcVar6), iVar3 == 0)) {
        pcVar2 = *(char **)&this->__context->field_0x8;
        pcVar6 = *(char **)(*(longlong *)((longlong)pvVar5 + 0x20) + 8);
        if (pcVar2 != pcVar6) {
          iVar3 = strcmp(pcVar2,pcVar6);
          return iVar3 == 0;
        }
        goto LAB_1400040f7;
      }
    }
    bVar7 = false;
  }
  return bVar7;
}

