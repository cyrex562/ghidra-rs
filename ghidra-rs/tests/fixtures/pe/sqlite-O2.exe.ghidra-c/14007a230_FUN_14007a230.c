
void FUN_14007a230(longlong *param_1,longlong param_2,uint param_3,undefined *param_4,
                  undefined4 param_5)

{
  char cVar1;
  byte bVar2;
  uint uVar3;
  longlong lVar4;
  ulonglong uVar5;
  int iVar6;
  byte *pbVar7;
  byte bVar8;
  byte *pbVar9;
  longlong lVar10;
  ulonglong uVar11;
  uint uVar12;
  undefined8 local_138;
  undefined8 uStack_130;
  byte *local_128;
  undefined8 uStack_120;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 local_e8;
  undefined8 uStack_e0;
  byte *local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  undefined8 local_98;
  undefined8 uStack_90;
  undefined8 *local_88;
  undefined8 *puStack_80;
  undefined8 local_78;
  undefined8 uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  undefined8 local_58;
  int local_4c;
  uint local_48;
  int local_44;
  
  uVar11 = (ulonglong)param_3;
  local_44 = 0;
  lVar4 = *param_1;
  local_108 = 0;
  uStack_100 = 0;
  local_118 = 0;
  uStack_110 = 0;
  local_128 = (byte *)0x0;
  uStack_120 = 0;
  local_138 = 0;
  uStack_130 = 0;
  local_f8 = 0;
  local_e8 = 0;
  uStack_e0 = 0;
  local_d8 = (byte *)0x0;
  uStack_d0 = 0;
  local_c8 = 0;
  uStack_c0 = 0;
  local_b8 = 0;
  uStack_b0 = 0;
  local_a8 = 0;
  local_98 = 0;
  uStack_90 = 0;
  local_88 = (undefined8 *)0x0;
  puStack_80 = (undefined8 *)0x0;
  local_78 = 0;
  uStack_70 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_58 = 0;
  if (*(char **)(param_2 + 0x10) == (char *)0x0) {
    pbVar7 = (byte *)0x0;
    cVar1 = *(char *)(lVar4 + 99);
  }
  else {
    pbVar7 = (byte *)FUN_14007fd20(lVar4,*(char **)(param_2 + 0x10),0,(undefined8 *)0x0);
    cVar1 = *(char *)(lVar4 + 99);
  }
  if (cVar1 != '\0') goto LAB_14007a3fe;
  uVar5 = (ulonglong)local_98 >> 8;
  local_98 = CONCAT71((int7)uVar5,0x2c);
  local_88 = &local_138;
  puStack_80 = &local_e8;
  uVar5 = (ulonglong)local_138 >> 8;
  local_138 = CONCAT71((int7)uVar5,0x39);
  uStack_120 = *(undefined8 *)(*(longlong *)(param_2 + 0x20) + 8);
  uVar5 = (ulonglong)local_e8 >> 8;
  local_e8 = CONCAT71((int7)uVar5,0x37);
  uStack_d0 = *(undefined8 *)(*(longlong *)(param_2 + 0x20) + 0x28);
  bVar2 = *pbVar7;
  bVar8 = bVar2;
  if (bVar2 == 0xaf) {
    bVar8 = pbVar7[2];
  }
  pbVar9 = pbVar7;
  local_128 = pbVar7;
  local_d8 = pbVar7;
  if (bVar8 == 0xb0) {
LAB_14007a344:
    uVar3 = **(uint **)(pbVar9 + 0x20);
    if ((ulonglong)uVar3 == 1) goto LAB_14007a355;
    local_44 = 0;
    if (bVar2 == 0x89) {
      iVar6 = FUN_140078d80(param_1,(char *)pbVar7);
    }
    else {
      uVar12 = *(uint *)(param_1 + 7);
      *(uint *)(param_1 + 7) = uVar12 + uVar3;
      iVar6 = uVar12 + 1;
      if (0 < (int)uVar3) {
        lVar10 = 0;
        local_4c = uVar12 + 1;
        local_48 = param_3;
        do {
          uVar12 = uVar12 + 1;
          FUN_140080140(param_1,*(byte **)(*(longlong *)(pbVar7 + 0x20) + 8 + lVar10),uVar12);
          lVar10 = lVar10 + 0x20;
        } while ((ulonglong)uVar3 * 0x20 != lVar10);
        uVar11 = (ulonglong)local_48;
        iVar6 = local_4c;
      }
    }
  }
  else {
    if (bVar8 == 0x89) {
      pbVar9 = *(byte **)(pbVar7 + 0x20);
      goto LAB_14007a344;
    }
LAB_14007a355:
    iVar6 = FUN_140077c70(param_1,pbVar7,&local_44);
  }
  pbVar9 = pbVar7;
  do {
    if ((*(uint *)(pbVar9 + 4) & 0x41000) == 0) {
      pbVar9[2] = *pbVar9;
      *pbVar9 = 0xaf;
      *(int *)(pbVar9 + 0x2c) = iVar6;
      break;
    }
    if ((*(uint *)(pbVar9 + 4) & 0x40000) == 0) {
      pbVar9 = pbVar9 + 0x10;
    }
    else {
      pbVar9 = (byte *)(*(longlong *)(pbVar9 + 0x20) + 8);
    }
    pbVar9 = *(byte **)pbVar9;
  } while (pbVar9 != (byte *)0x0);
  if (param_4 == (undefined *)0x0) {
    pbVar7[4] = pbVar7[4] | 1;
    FUN_140074a40((ulonglong *)param_1,(byte *)&local_98,uVar11);
  }
  else {
    (*(code *)param_4)(param_1,&local_98,uVar11,param_5);
  }
  if (local_44 != 0) {
    bVar2 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar2 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar2 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar2 * 4 + 200) = local_44;
    }
  }
LAB_14007a3fe:
  if (pbVar7 != (byte *)0x0) {
    FUN_14004fd70(lVar4,(char *)pbVar7);
  }
  return;
}

