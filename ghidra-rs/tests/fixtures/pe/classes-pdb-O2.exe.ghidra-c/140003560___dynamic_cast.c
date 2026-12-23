
void * __cdecl
__dynamic_cast(void *param_1,__class_type_info *param_2,__class_type_info *param_3,long64 param_4)

{
  void *pvVar1;
  longlong lVar2;
  __class_type_info *p_Var3;
  int iVar4;
  void *pvVar5;
  uint in_stack_ffffffffffffff58;
  __class_type_info *local_90;
  void *local_88;
  __class_type_info *local_80;
  long64 local_78;
  void *local_70;
  void *pvStack_68;
  undefined8 local_60;
  int iStack_58;
  int iStack_54;
  int local_50;
  undefined4 uStack_4c;
  undefined7 local_48;
  undefined1 uStack_41;
  undefined8 local_40;
  
  lVar2 = *(longlong *)(*(longlong *)param_1 + -0x10);
  p_Var3 = *(__class_type_info **)(*(longlong *)param_1 + -8);
  pvVar1 = (void *)((longlong)param_1 + lVar2);
  local_78 = param_4;
  if ((*(char **)&p_Var3->field_0x8 == *(char **)&param_3->field_0x8) ||
     (iVar4 = strcmp(*(char **)&p_Var3->field_0x8,*(char **)&param_3->field_0x8), iVar4 == 0)) {
    if (-1 < param_4) {
      if (lVar2 + param_4 == 0) {
        return pvVar1;
      }
      return (void *)0x0;
    }
    if (param_4 != -2) {
      local_70 = (void *)0x0;
      pvStack_68 = (void *)0x0;
      local_60 = 0;
      iStack_58 = 0;
      iStack_54 = 0;
      local_50 = 0;
      uStack_4c = 0;
      local_48 = 1;
      uStack_41 = 1;
      local_40 = 0;
      local_90 = param_3;
      local_88 = param_1;
      local_80 = param_2;
      (**(code **)(*(longlong *)param_3 + 0x28))(param_3,&local_90,pvVar1,pvVar1,1,0);
      if ((int)local_60 == 1) {
        return pvVar1;
      }
      return (void *)0x0;
    }
  }
  else {
    if ((-1 < param_4) &&
       (pvVar5 = (void *)((longlong)param_1 - param_4), (longlong)pvVar1 <= (longlong)pvVar5)) {
      local_70 = (void *)0x0;
      pvStack_68 = (void *)0x0;
      local_60 = 0;
      iStack_58 = 0;
      iStack_54 = 0;
      local_50 = 0;
      uStack_4c = 0;
      local_48 = 1;
      uStack_41 = 1;
      local_40 = 0;
      in_stack_ffffffffffffff58 = 0;
      local_90 = p_Var3;
      local_88 = pvVar5;
      local_80 = param_3;
      (**(code **)(*(longlong *)p_Var3 + 0x28))(p_Var3,&local_90,pvVar1,pvVar1,1,0);
      if ((int)local_60 != 0) {
        return pvVar5;
      }
    }
    local_70 = (void *)0x0;
    pvStack_68 = (void *)0x0;
    local_60 = 0;
    iStack_58 = 0;
    iStack_54 = 0;
    local_50 = 0;
    uStack_4c = 0;
    local_48 = 0;
    uStack_41 = 1;
    local_40 = 0;
    local_90 = param_3;
    local_88 = param_1;
    local_80 = param_2;
    local_78 = param_4;
    (**(code **)(*(longlong *)p_Var3 + 0x30))
              (p_Var3,&local_90,pvVar1,1,in_stack_ffffffffffffff58 & 0xffffff00);
    if (iStack_54 == 1) {
      if ((int)local_60 != 1) {
        if (local_50 != 0) {
          return (void *)0x0;
        }
        if (local_60._4_4_ != 1) {
          return (void *)0x0;
        }
        if (iStack_58 != 1) {
          return (void *)0x0;
        }
      }
      return local_70;
    }
    if ((iStack_54 == 0) && (iStack_58 == 1 && (local_60._4_4_ == 1 && local_50 == 1))) {
      return pvStack_68;
    }
  }
  return (void *)0x0;
}

