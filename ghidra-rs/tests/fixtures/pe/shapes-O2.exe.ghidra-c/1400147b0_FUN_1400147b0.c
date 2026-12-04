
undefined8 FUN_1400147b0(undefined4 *param_1,undefined4 *param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  bool bVar9;
  undefined7 extraout_var;
  undefined7 extraout_var_00;
  undefined8 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 local_a8;
  undefined4 uStack_a4;
  undefined4 uStack_a0;
  undefined4 uStack_9c;
  undefined4 local_98;
  undefined4 uStack_94;
  undefined4 uStack_90;
  undefined4 uStack_8c;
  undefined4 local_88;
  undefined4 uStack_84;
  undefined4 uStack_80;
  undefined4 uStack_7c;
  undefined4 local_78;
  undefined4 uStack_74;
  undefined4 uStack_70;
  undefined4 uStack_6c;
  undefined4 local_68;
  undefined4 uStack_64;
  undefined4 uStack_60;
  undefined4 uStack_5c;
  undefined4 local_58;
  undefined4 uStack_54;
  undefined4 uStack_50;
  undefined4 uStack_4c;
  undefined4 local_48;
  undefined4 uStack_44;
  undefined4 uStack_40;
  undefined4 uStack_3c;
  undefined4 local_38;
  undefined4 uStack_34;
  undefined4 uStack_30;
  undefined4 uStack_2c;
  
  uVar7 = *param_1;
  uVar8 = param_1[1];
  uVar1 = (undefined4)*(ulonglong *)(param_1 + 2);
  uVar2 = param_1[3];
  uVar5 = *(ulonglong *)(param_1 + 2);
  uVar11 = *param_2;
  uVar12 = param_2[1];
  uVar3 = (undefined4)*(ulonglong *)(param_2 + 2);
  uVar4 = param_2[3];
  uVar6 = *(ulonglong *)(param_2 + 2);
  local_a8 = uVar7;
  uStack_a4 = uVar8;
  uStack_a0 = uVar1;
  uStack_9c = uVar2;
  local_98 = uVar7;
  uStack_94 = uVar8;
  uStack_90 = uVar1;
  uStack_8c = uVar2;
  bVar9 = FUN_14001fe30((longlong *)&local_a8,(longlong *)&local_98);
  if ((int)CONCAT71(extraout_var,bVar9) != 0) goto LAB_140014833;
  local_88 = uVar11;
  uStack_84 = uVar12;
  uStack_80 = uVar3;
  uStack_7c = uVar4;
  local_78 = uVar11;
  uStack_74 = uVar12;
  uStack_70 = uVar3;
  uStack_6c = uVar4;
  bVar9 = FUN_14001fe30((longlong *)&local_88,(longlong *)&local_78);
  if ((int)CONCAT71(extraout_var_00,bVar9) == 0) {
    if ((longlong)(uVar6 ^ uVar5) < 0) {
      if (-1 < (longlong)uVar5) goto LAB_14001482d;
    }
    else {
      local_68 = uVar7;
      uStack_64 = uVar8;
      uStack_60 = uVar1;
      uStack_5c = uVar2;
      local_58 = uVar11;
      uStack_54 = uVar12;
      uStack_50 = uVar3;
      uStack_4c = uVar4;
      local_48 = uVar7;
      uStack_44 = uVar8;
      uStack_40 = uVar1;
      uStack_3c = uVar2;
      local_38 = uVar11;
      uStack_34 = uVar12;
      uStack_30 = uVar3;
      uStack_2c = uVar4;
      uVar10 = FUN_14001ff60((ulonglong *)&local_48,(ulonglong *)&local_38);
      if (-1 < (int)uVar10) {
LAB_14001482d:
        uVar7 = uVar11;
        uVar8 = uVar12;
      }
    }
  }
  uVar12 = uVar8;
  uVar11 = uVar7;
LAB_140014833:
  return CONCAT44(uVar12,uVar11);
}

