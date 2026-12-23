
bool __thiscall
__cxxabiv1::__pointer_to_member_type_info::can_catch_nested
          (__pointer_to_member_type_info *this,__shim_type_info *param_1)

{
  char *pcVar1;
  char *pcVar2;
  int iVar3;
  void *pvVar4;
  
  if (param_1 != (__shim_type_info *)0x0) {
    pvVar4 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                            (__class_type_info *)&_ZTIN10__cxxabiv129__pointer_to_member_type_infoE,
                            0);
    if (pvVar4 == (void *)0x0) {
      return false;
    }
    if ((*(uint *)((longlong)pvVar4 + 0x10) & ~(uint)this->_padding_) == 0) {
      pcVar1 = *(char **)(this->_padding_ + 8);
      pcVar2 = *(char **)(*(longlong *)((longlong)pvVar4 + 0x18) + 8);
      if ((pcVar1 == pcVar2) || (iVar3 = strcmp(pcVar1,pcVar2), iVar3 == 0)) {
        pcVar1 = *(char **)&this->__context->field_0x8;
        pcVar2 = *(char **)(*(longlong *)((longlong)pvVar4 + 0x20) + 8);
        if (pcVar1 == pcVar2) {
          return true;
        }
        iVar3 = strcmp(pcVar1,pcVar2);
        return iVar3 == 0;
      }
    }
  }
  return false;
}

