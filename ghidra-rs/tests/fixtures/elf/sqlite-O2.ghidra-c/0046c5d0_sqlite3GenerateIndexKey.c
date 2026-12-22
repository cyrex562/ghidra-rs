
int sqlite3GenerateIndexKey
              (long param_1,long param_2,int param_3,int param_4,int param_5,int *param_6,
              long param_7,int param_8)

{
  char *pcVar1;
  byte bVar2;
  ushort uVar3;
  short sVar4;
  long *plVar5;
  long lVar6;
  int iVar7;
  long lVar8;
  short sVar9;
  int iVar10;
  long lVar11;
  long lVar12;
  long lVar13;
  uint uVar14;
  char cVar15;
  
  plVar5 = *(long **)(param_1 + 0x10);
  if (param_6 == (int *)0x0) {
LAB_0046c7df:
    cVar15 = param_7 == 0;
    if ((param_5 == 0) || ((*(byte *)(param_2 + 99) & 8) == 0)) {
LAB_0046c660:
      uVar3 = *(ushort *)(param_2 + 0x60);
    }
    else {
LAB_0046c860:
      uVar3 = *(ushort *)(param_2 + 0x5e);
    }
    uVar14 = (uint)uVar3;
    iVar7 = sqlite3GetTempRange(param_1,uVar3);
    if ((iVar7 == param_8) && (cVar15 == '\0')) {
      if (*(long *)(param_7 + 0x48) != 0) {
        param_7 = 0;
      }
      goto joined_r0x0046c87e;
    }
  }
  else {
    lVar8 = *(long *)(param_2 + 0x48);
    if (lVar8 == 0) {
      *param_6 = 0;
      goto LAB_0046c7df;
    }
    iVar7 = *(int *)(param_1 + 0x44) + -1;
    *(int *)(param_1 + 0x44) = iVar7;
    *param_6 = iVar7;
    *(int *)(param_1 + 0x40) = param_3 + 1;
    sqlite3ExprIfFalseDup_constprop_0(param_1,lVar8,*param_6);
    *(undefined4 *)(param_1 + 0x40) = 0;
    if (param_5 != 0) {
      cVar15 = true;
      param_7 = 0;
      if ((*(byte *)(param_2 + 99) & 8) != 0) goto LAB_0046c860;
      goto LAB_0046c660;
    }
    uVar14 = (uint)*(ushort *)(param_2 + 0x60);
    iVar7 = sqlite3GetTempRange(param_1,*(ushort *)(param_2 + 0x60));
  }
  param_7 = 0;
joined_r0x0046c87e:
  if (uVar14 == 0) {
    if (param_4 != 0) {
      sqlite3VdbeAddOp3(plVar5,0x5f,iVar7,0,param_4);
    }
  }
  else {
    lVar8 = (long)(int)uVar14;
    lVar11 = 0;
    do {
      while( true ) {
        iVar10 = (int)lVar11;
        lVar13 = (long)iVar10;
        lVar12 = lVar11 * 2;
        sVar9 = *(short *)(*(long *)(param_2 + 8) + lVar11 * 2);
        if (param_7 != 0) {
          while( true ) {
            iVar10 = (int)lVar11;
            sVar4 = *(short *)(*(long *)(param_7 + 8) + lVar12);
            if ((sVar4 != sVar9) || (sVar4 == -2)) break;
            lVar11 = lVar11 + 1;
            if (lVar11 == lVar8) goto LAB_0046c790;
            sVar9 = *(short *)(*(long *)(param_2 + 8) + lVar11 * 2);
            lVar13 = (long)(int)lVar11;
            lVar12 = lVar11 * 2;
          }
        }
        if (sVar9 == -2) {
          lVar6 = *(long *)(param_2 + 0x50);
          *(int *)(param_1 + 0x40) = param_3 + 1;
          sqlite3ExprCodeCopy(param_1,*(undefined8 *)(lVar6 + lVar13 * 0x18 + 8),iVar10 + iVar7);
          *(undefined4 *)(param_1 + 0x40) = 0;
        }
        else {
          sqlite3ExprCodeGetColumnOfTable
                    (*(undefined8 *)(param_1 + 0x10),*(undefined8 *)(param_2 + 0x18),param_3);
        }
        if ((((-1 < *(short *)(*(long *)(param_2 + 8) + lVar12)) && (0 < (int)plVar5[0x13])) &&
            (pcVar1 = (char *)(plVar5[0x12] + ((long)(int)plVar5[0x13] * 3 + -3) * 8),
            *pcVar1 == 'U')) && (*(char *)(*plVar5 + 99) == '\0')) break;
        lVar11 = lVar11 + 1;
        if (lVar8 == lVar11) goto LAB_0046c790;
      }
      lVar11 = lVar11 + 1;
      freeP4(*plVar5,(int)pcVar1[1],*(undefined8 *)(pcVar1 + 0x10));
      pcVar1[0x10] = '\0';
      pcVar1[0x11] = '\0';
      pcVar1[0x12] = '\0';
      pcVar1[0x13] = '\0';
      pcVar1[0x14] = '\0';
      pcVar1[0x15] = '\0';
      pcVar1[0x16] = '\0';
      pcVar1[0x17] = '\0';
      pcVar1[0] = -0x4d;
      pcVar1[1] = '\0';
    } while (lVar8 != lVar11);
LAB_0046c790:
    if (param_4 != 0) {
      sqlite3VdbeAddOp3(plVar5,0x5f,iVar7,uVar14,param_4);
    }
    if (uVar14 == 1) {
      if (iVar7 == 0) {
        return 0;
      }
      bVar2 = *(byte *)(param_1 + 0x1f);
      if (bVar2 < 8) {
        *(byte *)(param_1 + 0x1f) = bVar2 + 1;
        *(int *)(param_1 + 200 + (ulong)bVar2 * 4) = iVar7;
        return iVar7;
      }
      return iVar7;
    }
  }
  if (*(int *)(param_1 + 0x28) < (int)uVar14) {
    *(uint *)(param_1 + 0x28) = uVar14;
    *(int *)(param_1 + 0x2c) = iVar7;
  }
  return iVar7;
}

