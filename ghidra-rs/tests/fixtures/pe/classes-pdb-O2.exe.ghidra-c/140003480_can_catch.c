
bool __thiscall
__cxxabiv1::__class_type_info::can_catch
          (__class_type_info *this,__shim_type_info *param_1,void **param_2)

{
  int iVar1;
  bool bVar2;
  longlong *local_80;
  undefined8 local_78;
  __class_type_info *local_70;
  undefined8 local_68;
  void *local_60;
  undefined8 uStack_58;
  undefined8 local_50;
  undefined7 uStack_48;
  undefined1 local_41;
  undefined7 uStack_40;
  undefined8 uStack_39;
  undefined1 local_31;
  undefined8 local_30;
  
  bVar2 = true;
  if (*(char **)&this->field_0x8 != *(char **)&param_1->field_0x8) {
    iVar1 = strcmp(*(char **)&this->field_0x8,*(char **)&param_1->field_0x8);
    if (iVar1 != 0) {
      bVar2 = false;
      local_80 = __dynamic_cast(param_1,(__class_type_info *)&_ZTIN10__cxxabiv116__shim_type_infoE,
                                (__class_type_info *)&_ZTIN10__cxxabiv117__class_type_infoE,0);
      if (local_80 != (longlong *)0x0) {
        local_78 = 0;
        local_68 = 0xffffffffffffffff;
        uStack_40 = 0;
        local_60 = (void *)0x0;
        uStack_58 = 0;
        local_50 = 0;
        uStack_48 = 0;
        local_41 = 0;
        local_31 = 1;
        local_30 = 0;
        uStack_39 = 0x100;
        local_70 = this;
        (**(code **)(*local_80 + 0x38))(local_80,&local_80,*param_2,1);
        bVar2 = (int)local_50 == 1;
        if (bVar2) {
          *param_2 = local_60;
        }
      }
    }
  }
  return bVar2;
}

