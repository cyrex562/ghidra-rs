
ulonglong FUN_140003480(longlong param_1,longlong *param_2,undefined8 *param_3)

{
  int iVar1;
  undefined8 unaff_RDI;
  ulonglong uVar2;
  longlong *local_80;
  undefined8 local_78;
  longlong local_70;
  undefined8 local_68;
  undefined8 local_60;
  undefined8 uStack_58;
  undefined8 local_50;
  undefined7 uStack_48;
  undefined1 local_41;
  undefined7 uStack_40;
  undefined8 uStack_39;
  undefined1 local_31;
  undefined8 local_30;
  
  uVar2 = CONCAT71((int7)((ulonglong)unaff_RDI >> 8),1);
  if (*(char **)(param_1 + 8) != (char *)param_2[1]) {
    iVar1 = strcmp(*(char **)(param_1 + 8),(char *)param_2[1]);
    if (iVar1 != 0) {
      uVar2 = 0;
      local_80 = (longlong *)
                 FUN_140003560(param_2,&PTR_PTR_140055b88,(longlong *)&PTR_PTR_140055be8,0);
      if (local_80 != (longlong *)0x0) {
        local_78 = 0;
        local_68 = 0xffffffffffffffff;
        uStack_40 = 0;
        local_60 = 0;
        uStack_58 = 0;
        local_50 = 0;
        uStack_48 = 0;
        local_41 = 0;
        local_31 = 1;
        local_30 = 0;
        uStack_39 = 0x100;
        local_70 = param_1;
        (**(code **)(*local_80 + 0x38))(local_80,&local_80,*param_3,1);
        uVar2 = (ulonglong)((int)local_50 == 1);
        if ((int)local_50 == 1) {
          *param_3 = local_60;
        }
      }
    }
  }
  return uVar2 & 0xffffffff;
}

