
void sqlite3TableAffinity(long *param_1,long param_2,ulong param_3)

{
  long lVar1;
  uint uVar2;
  undefined4 uVar3;
  undefined4 uVar4;
  undefined4 uVar5;
  usize uVar6;
  int iVar7;
  short sVar8;
  undefined4 *puVar9;
  undefined1 *puVar10;
  long lVar11;
  int iVar12;
  c_char *s;
  long lVar13;
  
  iVar7 = (int)param_3;
  if ((*(byte *)(param_2 + 0x32) & 1) == 0) {
    s = *(c_char **)(param_2 + 0x18);
    if (s == (c_char *)0x0) {
      lVar13 = *param_1;
      s = (c_char *)sqlite3Malloc((long)*(short *)(param_2 + 0x36) + 1);
      if (s == (c_char *)0x0) {
        if (*(char *)(lVar13 + 99) != '\0') {
          return;
        }
        if (*(char *)(lVar13 + 100) != '\0') {
          return;
        }
        *(undefined1 *)(lVar13 + 99) = 1;
        if (0 < *(int *)(lVar13 + 0xdc)) {
          *(undefined4 *)(lVar13 + 400) = 1;
        }
        *(undefined2 *)(lVar13 + 0x19c) = 0;
        *(int *)(lVar13 + 0x198) = *(int *)(lVar13 + 0x198) + 1;
        if (*(long *)(lVar13 + 0x158) == 0) {
          return;
        }
        *(undefined4 *)(*(long *)(lVar13 + 0x158) + 0x18) = 7;
        return;
      }
      sVar8 = *(short *)(param_2 + 0x36);
      if (sVar8 < 1) {
        lVar13 = 0;
      }
      else {
        lVar11 = 0;
        lVar13 = 0;
        iVar12 = 0;
        do {
          lVar1 = *(long *)(param_2 + 8) + lVar11;
          if ((*(ushort *)(lVar1 + 0xe) >> 5 & 1) == 0) {
            s[iVar12] = *(c_char *)(lVar1 + 9);
            iVar12 = iVar12 + 1;
            sVar8 = *(short *)(param_2 + 0x36);
          }
          lVar13 = lVar13 + 1;
          lVar11 = lVar11 + 0x10;
        } while (lVar13 < sVar8);
        lVar13 = (long)iVar12;
      }
      do {
        s[lVar13] = 0;
        if (lVar13 < 1) break;
        lVar11 = lVar13 + -1;
        lVar13 = lVar13 + -1;
      } while (s[lVar11] < 0x42);
      *(c_char **)(param_2 + 0x18) = s;
    }
    uVar6 = strlen(s);
    uVar2 = (uint)uVar6 & 0x3fffffff;
    if ((uVar6 & 0x3fffffff) == 0) {
      return;
    }
    if (iVar7 != 0) {
      sqlite3VdbeAddOp4(param_1,0x5e,param_3 & 0xffffffff,uVar2,0,s,uVar2);
      return;
    }
    if (*(char *)(*param_1 + 99) == '\0') {
      vdbeChangeP4Full(param_1,param_1[0x12] + (long)(int)param_1[0x13] * 0x18 + -0x18,s);
      return;
    }
    freeP4(*param_1,uVar2,s);
    return;
  }
  if (iVar7 != 0) {
    iVar12 = (int)param_1[0x13];
    sVar8 = *(short *)(param_2 + 0x38);
    if (iVar12 < *(int *)((long)param_1 + 0x9c)) {
      puVar9 = (undefined4 *)(param_1[0x12] + (long)iVar12 * 0x18);
      *(int *)(param_1 + 0x13) = iVar12 + 1;
      *puVar9 = 0x5d;
      puVar9[1] = iVar7;
      puVar9[2] = (int)sVar8;
      puVar9[3] = 0;
      *(undefined8 *)(puVar9 + 4) = 0;
    }
    else {
      growOp3(param_1,0x5d,param_3,(long)sVar8,0);
    }
    if (*(char *)(*param_1 + 99) == '\0') {
      lVar13 = param_1[0x12] + (long)(int)param_1[0x13] * 0x18;
      *(undefined1 *)(lVar13 + -0x17) = 0xfa;
      *(long *)(lVar13 + -8) = param_2;
      return;
    }
    return;
  }
  if (*(char *)(*param_1 + 99) == '\0') {
    lVar11 = param_1[0x12] + (long)(int)param_1[0x13] * 0x18;
    *(long *)(lVar11 + -8) = param_2;
    lVar13 = *param_1;
    *(undefined1 *)(lVar11 + -0x17) = 0xfa;
    iVar7 = (int)param_1[0x13];
    if (*(char *)(lVar13 + 99) == '\0') {
      puVar10 = (undefined1 *)(param_1[0x12] + (long)iVar7 * 0x18 + -0x18);
      goto LAB_010abf98;
    }
  }
  else {
    iVar7 = (int)param_1[0x13];
  }
  puVar10 = &sqlite3VdbeGetOp_dummy;
LAB_010abf98:
  iVar12 = *(int *)((long)param_1 + 0x9c);
  uVar5 = *(undefined4 *)(puVar10 + 0xc);
  uVar3 = *(undefined4 *)(puVar10 + 4);
  uVar4 = *(undefined4 *)(puVar10 + 8);
  *puVar10 = 0x5d;
  if (iVar7 < iVar12) {
    puVar9 = (undefined4 *)(param_1[0x12] + (long)iVar7 * 0x18);
    *(int *)(param_1 + 0x13) = iVar7 + 1;
    *puVar9 = 0x5f;
    puVar9[1] = uVar3;
    puVar9[2] = uVar4;
    puVar9[3] = uVar5;
    *(undefined8 *)(puVar9 + 4) = 0;
    return;
  }
  growOp3(param_1,0x5f);
  return;
}

