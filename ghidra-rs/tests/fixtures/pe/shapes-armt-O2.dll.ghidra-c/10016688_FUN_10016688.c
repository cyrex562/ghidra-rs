
void FUN_10016688(undefined8 *param_1,uint *param_2,uint *param_3,uint param_4)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  int *piVar5;
  uint uVar6;
  uint uVar7;
  uint local_68;
  uint uStack_64;
  uint uStack_60;
  uint local_5c;
  int local_58;
  int local_54;
  int iStack_50;
  uint local_4c;
  uint local_48;
  uint uStack_44;
  uint uStack_40;
  uint local_3c;
  undefined8 local_38;
  undefined8 uStack_30;
  
  FUN_10016840(&local_68,param_2,param_3);
  uVar6 = local_4c & 0x7fffffff;
  if (uVar6 < 0x7fff0000 ||
      0x7fff0000 - uVar6 <
      (uint)((uint)-iStack_50 < (uint)((uint)-local_54 < (uint)(local_58 == 0)))) {
    if ((local_58 == 0 && iStack_50 == 0) && (local_54 == 0 && uVar6 == 0)) {
      piVar5 = &DAT_100328e0;
    }
    else {
      piVar5 = &DAT_100328f0;
      if ((int)local_4c < 0) {
        piVar5 = &DAT_100328e8;
      }
      if ((piVar5[1] & 1U) == 0) goto LAB_1001671c;
    }
    if (*piVar5 == 0) goto LAB_10016760;
  }
LAB_1001671c:
  if ((~local_68 & 1) != (uint)(((local_5c & 0x7fffffff) >> 0x10) + param_4 != 0)) {
    uVar6 = (local_4c ^ local_5c) >> 0x1e & 2;
    uVar4 = local_68 - uVar6;
    bVar2 = uStack_64 < (uVar6 <= local_68);
    uVar6 = uStack_64 - (uVar6 > local_68);
    bVar1 = uStack_60 == 0;
    bVar3 = (uStack_64 != 0 || bVar2) <= uStack_60;
    uVar7 = uStack_60 - (uStack_64 == 0 && !bVar2);
    local_68 = uVar4 + 1;
    bVar2 = CARRY4(uVar6,(uint)(0xfffffffe < uVar4));
    uStack_64 = uVar6 + (0xfffffffe < uVar4);
    uStack_60 = uVar7 + bVar2;
    local_5c = (local_5c - (bVar1 && bVar3)) + (uint)CARRY4(uVar7,(uint)bVar2);
  }
LAB_10016760:
  local_48 = local_68;
  uStack_44 = uStack_64;
  uStack_40 = uStack_60;
  local_3c = local_5c;
  FUN_10008e48((uint *)&local_38,&local_48,param_4);
  *param_1 = local_38;
  param_1[1] = uStack_30;
  return;
}

