
bool __thiscall
__cxxabiv1::__pointer_type_info::can_catch_nested
          (__pointer_type_info *this,__shim_type_info *param_1)

{
  uint uVar1;
  void *pvVar2;
  bool bVar3;
  int iVar4;
  void *pvVar5;
  __pointer_to_member_type_info *this_00;
  
  while( true ) {
    if (param_1 == (__shim_type_info *)0x0) {
      return false;
    }
    pvVar5 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                            (__class_type_info *)&_ZTIN10__cxxabiv119__pointer_type_infoE,0);
    if (pvVar5 == (void *)0x0) {
      return false;
    }
    uVar1 = *(uint *)&this->field_0x10;
    if ((*(uint *)((longlong)pvVar5 + 0x10) & ~uVar1) != 0) {
      return false;
    }
    pvVar2 = *(void **)&this->field_0x18;
    param_1 = *(__shim_type_info **)((longlong)pvVar5 + 0x18);
    if (*(char **)((longlong)pvVar2 + 8) == *(char **)&param_1->field_0x8) break;
    iVar4 = strcmp(*(char **)((longlong)pvVar2 + 8),*(char **)&param_1->field_0x8);
    if (iVar4 == 0) {
      return true;
    }
    if ((uVar1 & 1) == 0) {
      return false;
    }
    this = __dynamic_cast(pvVar2,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                          (__class_type_info *)&_ZTIN10__cxxabiv119__pointer_type_infoE,0);
    if (this == (__pointer_type_info *)0x0) {
      this_00 = __dynamic_cast(pvVar2,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                               (__class_type_info *)
                               &_ZTIN10__cxxabiv129__pointer_to_member_type_infoE,0);
      if (this_00 == (__pointer_to_member_type_info *)0x0) {
        return false;
      }
      bVar3 = __pointer_to_member_type_info::can_catch_nested(this_00,param_1);
      return bVar3;
    }
  }
  return true;
}

