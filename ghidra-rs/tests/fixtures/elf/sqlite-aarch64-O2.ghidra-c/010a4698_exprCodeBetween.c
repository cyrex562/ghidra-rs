
void exprCodeBetween(long *param_1,long param_2,undefined4 param_3,code *param_4,undefined4 param_5)

{
  uint uVar1;
  char cVar2;
  byte bVar3;
  int iVar4;
  char *pcVar5;
  char cVar6;
  char *pcVar7;
  long lVar8;
  int iVar9;
  ulong uVar10;
  long lVar11;
  int local_164;
  undefined8 local_160;
  undefined8 uStack_158;
  char *local_150;
  undefined8 uStack_148;
  undefined8 local_140;
  undefined8 uStack_138;
  undefined8 uStack_130;
  undefined8 uStack_128;
  undefined8 local_120;
  undefined8 local_110;
  undefined8 uStack_108;
  char *local_100;
  undefined8 uStack_f8;
  undefined8 local_f0;
  undefined8 uStack_e8;
  undefined8 local_e0;
  undefined8 uStack_d8;
  undefined8 local_d0;
  undefined8 local_c0;
  undefined8 uStack_b8;
  undefined8 *local_b0;
  undefined8 *puStack_a8;
  undefined8 local_a0;
  undefined8 uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  
  lVar8 = *param_1;
  local_164 = 0;
  uStack_158 = 0;
  local_160 = 0;
  uStack_148 = 0;
  local_150 = (char *)0x0;
  uStack_108 = 0;
  local_110 = 0;
  uStack_f8 = 0;
  local_100 = (char *)0x0;
  uStack_e8 = 0;
  local_f0 = 0;
  uStack_d8 = 0;
  local_e0 = 0;
  local_d0 = 0;
  uStack_138 = 0;
  local_140 = 0;
  uStack_128 = 0;
  uStack_130 = 0;
  local_120 = 0;
  uStack_b8 = 0;
  local_c0 = 0;
  puStack_a8 = (undefined8 *)0x0;
  local_b0 = (undefined8 *)0x0;
  uStack_98 = 0;
  local_a0 = 0;
  uStack_88 = 0;
  uStack_90 = 0;
  local_80 = 0;
  if (*(long *)(param_2 + 0x10) == 0) {
    pcVar5 = (char *)0x0;
    cVar2 = *(char *)(lVar8 + 99);
  }
  else {
    pcVar5 = (char *)exprDup(lVar8,*(long *)(param_2 + 0x10),0,0);
    cVar2 = *(char *)(lVar8 + 99);
  }
  if (cVar2 != '\0') goto LAB_010a4868;
  uVar10 = (ulong)local_c0 >> 8;
  local_c0 = CONCAT71((int7)uVar10,0x2c);
  puStack_a8 = &local_160;
  uStack_f8 = *(undefined8 *)(*(long *)(param_2 + 0x20) + 8);
  uVar10 = (ulong)local_110 >> 8;
  local_110 = CONCAT71((int7)uVar10,0x39);
  uVar10 = (ulong)local_160 >> 8;
  local_160 = CONCAT71((int7)uVar10,0x37);
  cVar2 = *pcVar5;
  uStack_148 = *(undefined8 *)(*(long *)(param_2 + 0x20) + 0x20);
  cVar6 = cVar2;
  if (cVar2 == -0x51) {
    cVar6 = pcVar5[2];
  }
  pcVar7 = pcVar5;
  local_150 = pcVar5;
  local_100 = pcVar5;
  local_b0 = &local_110;
  if (cVar6 == -0x50) {
LAB_010a4798:
    uVar1 = **(uint **)(pcVar7 + 0x20);
    uVar10 = (ulong)uVar1;
    if (uVar1 == 1) goto LAB_010a47a8;
    local_164 = 0;
    if (cVar2 == -0x77) {
      iVar4 = sqlite3CodeSubselect(param_1,pcVar5);
    }
    else {
      iVar4 = (int)param_1[7] + 1;
      *(uint *)(param_1 + 7) = (int)param_1[7] + uVar1;
      if (0 < (int)uVar1) {
        lVar11 = 8;
        iVar9 = iVar4;
        do {
          sqlite3ExprCodeFactorable
                    (param_1,*(undefined8 *)(*(long *)(pcVar5 + 0x20) + lVar11),iVar9);
          uVar10 = uVar10 - 1;
          iVar9 = iVar9 + 1;
          lVar11 = lVar11 + 0x18;
        } while (uVar10 != 0);
      }
    }
  }
  else {
    if (cVar6 == -0x77) {
      pcVar7 = *(char **)(pcVar5 + 0x20);
      goto LAB_010a4798;
    }
LAB_010a47a8:
    iVar4 = sqlite3ExprCodeTemp(param_1,pcVar5,&local_164);
  }
  pcVar7 = pcVar5;
  do {
    if ((*(uint *)(pcVar7 + 4) & 0x41000) == 0) {
      cVar2 = *pcVar7;
      *(int *)(pcVar7 + 0x2c) = iVar4;
      *pcVar7 = -0x51;
      pcVar7[2] = cVar2;
      break;
    }
    if ((*(uint *)(pcVar7 + 4) >> 0x12 & 1) == 0) {
      pcVar7 = pcVar7 + 0x10;
    }
    else {
      pcVar7 = (char *)(*(long *)(pcVar7 + 0x20) + 8);
    }
    pcVar7 = *(char **)pcVar7;
  } while (pcVar7 != (char *)0x0);
  if (param_4 == (code *)0x0) {
    *(uint *)(pcVar5 + 4) = *(uint *)(pcVar5 + 4) | 1;
    sqlite3ExprCodeTarget(param_1,&local_c0,param_3);
  }
  else {
    (*param_4)(param_1,&local_c0,param_3,param_5);
  }
  if (local_164 != 0) {
    bVar3 = *(byte *)((long)param_1 + 0x1f);
    if (bVar3 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar3 + 1;
      *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200) = local_164;
    }
  }
LAB_010a4868:
  if (pcVar5 != (char *)0x0) {
    sqlite3ExprDeleteNN(lVar8,pcVar5);
  }
  return;
}

