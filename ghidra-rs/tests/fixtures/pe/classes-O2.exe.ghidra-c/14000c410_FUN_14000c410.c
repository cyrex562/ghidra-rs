
ulonglong * FUN_14000c410(ulonglong *param_1,ulonglong param_2,ulonglong param_3,undefined *param_4)

{
  int iVar1;
  byte *pbVar2;
  ulonglong uVar3;
  byte *pbVar4;
  uint uVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  uint uVar8;
  ulonglong uVar9;
  byte local_33;
  byte local_32 [10];
  
  pbVar2 = local_32 + 10;
  if ((int)param_2 < 0) {
    pbVar4 = local_32;
    local_33 = 0x2d;
    param_2 = (ulonglong)(uint)-(int)param_2;
  }
  else {
    pbVar4 = &local_33;
  }
  uVar5 = (uint)param_2;
  if ((longlong)(local_32 + (10 - (longlong)pbVar4)) < 10) {
    iVar1 = 0x1f;
    if ((uVar5 | 1) != 0) {
      for (; (uVar5 | 1) >> iVar1 == 0; iVar1 = iVar1 + -1) {
      }
    }
    uVar8 = iVar1 * 0x4d1 + 0x4d1U >> 0xc;
    param_4 = &DAT_140056ce0;
    param_3 = (ulonglong)((uVar8 - (uVar5 < *(uint *)(&DAT_140056ce0 + (ulonglong)uVar8 * 4))) + 1);
    if ((longlong)(local_32 + (10 - (longlong)pbVar4)) < (longlong)param_3) goto LAB_14000c483;
  }
  pbVar2 = FUN_14000e160(pbVar4,uVar5);
LAB_14000c483:
  uVar7 = (longlong)pbVar2 - (longlong)&local_33;
  if (0xfffffffffffffff6 < uVar7) {
                    /* WARNING: Subroutine does not return */
    FUN_140007db0(pbVar4,param_2,param_3,param_4);
  }
  if (uVar7 < 0x17) {
    *(char *)param_1 = (char)uVar7 * '\x02';
    puVar6 = (undefined8 *)((longlong)param_1 + 1);
  }
  else {
    uVar3 = (uVar7 & 0xfffffffffffffff8) + 8;
    uVar9 = 0x1a;
    if (uVar3 != 0x18) {
      uVar9 = uVar3;
    }
    puVar6 = (undefined8 *)FUN_140004c30(uVar9,param_2,param_3,param_4);
    *param_1 = uVar9 | 1;
    param_1[1] = uVar7;
    param_1[2] = (ulonglong)puVar6;
  }
  FUN_140010230(puVar6,(undefined8 *)&local_33,uVar7);
  *(undefined1 *)((longlong)puVar6 + uVar7) = 0;
  return param_1;
}

