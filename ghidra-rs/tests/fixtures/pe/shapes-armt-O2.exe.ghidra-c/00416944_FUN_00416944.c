
void FUN_00416944(uint *param_1,uint *param_2,uint *param_3)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  bool bVar4;
  int *piVar5;
  uint uVar6;
  uint uVar7;
  uint local_48;
  uint uStack_44;
  uint uStack_40;
  uint local_3c;
  int local_38;
  int local_34;
  int iStack_30;
  uint local_2c;
  
  FUN_00416a00(&local_48,param_2,param_3);
  uVar7 = local_2c & 0x7fffffff;
  if (uVar7 < 0x7fff0000 ||
      0x7fff0000 - uVar7 <
      (uint)((uint)-iStack_30 < (uint)((uint)-local_34 < (uint)(local_38 == 0)))) {
    if ((local_34 == 0 && uVar7 == 0) && (local_38 == 0 && iStack_30 == 0)) {
      piVar5 = &DAT_00433a30;
    }
    else {
      piVar5 = &DAT_00433a40;
      if ((int)local_2c < 0) {
        piVar5 = &DAT_00433a38;
      }
      if ((piVar5[1] & 1U) == 0) goto LAB_004169cc;
    }
    if (*piVar5 == 0) goto LAB_004169ea;
  }
LAB_004169cc:
  if ((local_48 & 1) == 0) {
    uVar6 = local_48 | 1;
    uVar7 = (local_2c ^ local_3c) >> 0x1e;
    local_48 = uVar6 - uVar7;
    bVar1 = uStack_44 != 0;
    bVar3 = uStack_44 < (uVar7 <= uVar6);
    uStack_44 = uStack_44 - (uVar7 > uVar6);
    bVar2 = uStack_40 == 0;
    bVar4 = (bVar1 || bVar3) <= uStack_40;
    uStack_40 = uStack_40 - (!bVar1 && !bVar3);
    local_3c = local_3c - (bVar2 && bVar4);
  }
LAB_004169ea:
  *param_1 = local_48;
  param_1[1] = uStack_44;
  param_1[2] = uStack_40;
  param_1[3] = local_3c;
  return;
}

