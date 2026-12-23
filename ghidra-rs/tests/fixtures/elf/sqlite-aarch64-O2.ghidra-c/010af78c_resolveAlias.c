
void resolveAlias(long *param_1,long param_2,int param_3,char *param_4,uint param_5)

{
  ulong len;
  int iVar1;
  undefined8 *puVar2;
  usize uVar3;
  undefined8 *puVar4;
  ____u8 puVar5;
  long lVar6;
  uint uVar7;
  undefined8 uVar8;
  long lVar9;
  c_char *pcVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 uVar15;
  undefined8 local_80;
  code *pcStack_78;
  undefined8 local_70;
  undefined8 uStack_68;
  undefined8 uStack_60;
  ulong local_58;
  
  lVar9 = *param_1;
  lVar6 = *(long *)(param_2 + (long)param_3 * 0x18 + 8);
  if (lVar6 == 0) {
    if (*(char *)(lVar9 + 99) != '\0') {
      return;
    }
    puVar2 = (undefined8 *)0x0;
  }
  else {
    puVar2 = (undefined8 *)exprDup(lVar9,lVar6,0,0);
    if (*(char *)(lVar9 + 99) != '\0') {
      if (puVar2 == (undefined8 *)0x0) {
        return;
      }
      sqlite3ExprDeleteNN(lVar9,puVar2);
      return;
    }
    if (0 < (int)param_5) {
      uStack_68 = 0;
      local_70 = 0;
      uStack_60 = 0;
      local_80 = 0;
      pcStack_78 = incrAggDepth;
      local_58 = (ulong)param_5;
      if (puVar2 != (undefined8 *)0x0) {
        walkExpr(&local_80,puVar2);
      }
    }
  }
  if ((*param_4 == 'p') && (pcVar10 = *(c_char **)(param_4 + 8), pcVar10 != (c_char *)0x0)) {
    uVar3 = strlen(pcVar10);
    len = uVar3 & 0x3fffffff;
    if ((len != 0) &&
       (puVar4 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,len + 0x49),
       puVar4 != (undefined8 *)0x0)) {
      puVar5 = (____u8)(puVar4 + 9);
      puVar4[8] = 0;
      puVar4[1] = 0;
      *puVar4 = 0;
      puVar4[3] = 0;
      puVar4[2] = 0;
      *(undefined1 *)puVar4 = 0x70;
      puVar4[5] = 0;
      puVar4[4] = 0;
      puVar4[7] = 0;
      puVar4[6] = 0;
      *(undefined2 *)((long)puVar4 + 0x32) = 0xffff;
      puVar4[1] = puVar5;
      memcpyFast(puVar5,pcVar10,len);
      puVar4[2] = puVar2;
      *(undefined4 *)(puVar4 + 5) = 1;
      puVar5[len] = 0;
      *(undefined4 *)((long)puVar4 + 4) = 0x1100;
      puVar2 = puVar4;
    }
  }
  *(uint *)(param_4 + 4) = *(uint *)(param_4 + 4) | 0x8000000;
  sqlite3ExprDeleteNN(lVar9,param_4);
  uVar8 = *puVar2;
  *(undefined8 *)(param_4 + 8) = puVar2[1];
  *(undefined8 *)param_4 = uVar8;
  uVar15 = puVar2[5];
  uVar14 = puVar2[4];
  uVar11 = puVar2[7];
  uVar8 = puVar2[6];
  uVar13 = puVar2[3];
  uVar12 = puVar2[2];
  *(undefined8 *)(param_4 + 0x40) = puVar2[8];
  uVar7 = *(uint *)(param_4 + 4);
  *(undefined8 *)(param_4 + 0x28) = uVar15;
  *(undefined8 *)(param_4 + 0x20) = uVar14;
  *(undefined8 *)(param_4 + 0x38) = uVar11;
  *(undefined8 *)(param_4 + 0x30) = uVar8;
  *(undefined8 *)(param_4 + 0x18) = uVar13;
  *(undefined8 *)(param_4 + 0x10) = uVar12;
  if (((uVar7 >> 10 & 1) == 0) && (pcVar10 = *(c_char **)(param_4 + 8), pcVar10 != (c_char *)0x0)) {
    uVar3 = strlen(pcVar10);
    puVar5 = (____u8)sqlite3DbMallocRawNN(lVar9,uVar3 + 1);
    if (puVar5 != (____u8)0x0) {
      memcpyFast(puVar5,pcVar10,uVar3 + 1);
    }
    *(____u8 *)(param_4 + 8) = puVar5;
    uVar7 = *(uint *)(param_4 + 4) | 0x10000;
    *(uint *)(param_4 + 4) = uVar7;
  }
  if (((uVar7 >> 0x18 & 1) != 0) && (*(long *)(param_4 + 0x40) != 0)) {
    *(char **)(*(long *)(param_4 + 0x40) + 0x70) = param_4;
  }
  if (*(long *)(lVar9 + 0x2f8) != 0) {
    measureAllocationSize(lVar9,puVar2);
    return;
  }
  if (puVar2 < *(undefined8 **)(lVar9 + 0x1e8)) {
    if (puVar2 < *(undefined8 **)(lVar9 + 0x1d8)) {
      if (puVar2 < *(undefined8 **)(lVar9 + 0x1e0)) goto LAB_010af9b4;
      uVar8 = *(undefined8 *)(lVar9 + 0x1c0);
      *(undefined8 **)(lVar9 + 0x1c0) = puVar2;
    }
    else {
      uVar8 = *(undefined8 *)(lVar9 + 0x1d0);
      *(undefined8 **)(lVar9 + 0x1d0) = puVar2;
    }
    *puVar2 = uVar8;
  }
  else {
LAB_010af9b4:
    if (sqlite3Config != 0) {
      iVar1 = (*DAT_01118580)(puVar2);
      sqlite3Stat = sqlite3Stat - iVar1;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(puVar2);
  }
  return;
}

