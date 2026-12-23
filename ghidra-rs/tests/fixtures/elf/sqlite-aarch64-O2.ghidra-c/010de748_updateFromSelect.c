
void updateFromSelect(long *param_1,undefined4 param_2,long param_3,int *param_4,long param_5,
                     long param_6)

{
  int iVar1;
  short sVar2;
  long lVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  undefined8 uVar6;
  undefined1 uVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  int iVar11;
  ulong uVar12;
  int *piVar13;
  undefined1 local_88 [4];
  undefined4 local_84;
  uint local_80;
  undefined4 local_7c;
  undefined4 uStack_78;
  undefined8 local_70;
  
  lVar9 = *param_1;
  lVar10 = *(long *)(param_5 + 0x28);
  lVar3 = sqlite3SrcListDup(lVar9,param_5,0);
  if (param_6 == 0) {
    uVar4 = 0;
  }
  else {
    uVar4 = exprDup(lVar9,param_6,0,0);
  }
  if (lVar3 != 0) {
    lVar8 = *(long *)(lVar3 + 0x28);
    *(undefined4 *)(lVar3 + 0x48) = 0xffffffff;
    *(undefined8 *)(lVar3 + 0x28) = 0;
    *(ushort *)(lVar3 + 0x45) = *(ushort *)(lVar3 + 0x45) | 0x100;
    *(int *)(lVar8 + 0x2c) = *(int *)(lVar8 + 0x2c) + -1;
  }
  if (param_3 == 0) {
    if (*(char *)(lVar10 + 0x3f) == '\x02') {
      if (*(short *)(lVar10 + 0x36) < 1) {
        piVar13 = (int *)0x0;
      }
      else {
        iVar11 = 0;
        piVar13 = (int *)0x0;
        do {
          puVar5 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
          if (puVar5 != (undefined8 *)0x0) {
            puVar5[8] = 0;
            puVar5[1] = 0;
            *puVar5 = 0;
            puVar5[3] = 0;
            puVar5[2] = 0;
            puVar5[5] = 0;
            puVar5[4] = 0;
            puVar5[7] = 0;
            puVar5[6] = 0;
            *(undefined1 *)puVar5 = 0x4b;
            *(undefined2 *)((long)puVar5 + 0x32) = 0xffff;
            exprSetHeight(puVar5);
            if (*(int *)(*param_1 + 0x94) < *(int *)(puVar5 + 5)) {
              sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
            }
            *(short *)(puVar5 + 6) = (short)iVar11 + 1;
          }
          if (piVar13 == (int *)0x0) {
            piVar13 = (int *)sqlite3ExprListAppendNew(*param_1,puVar5);
          }
          else {
            iVar1 = *piVar13;
            if (iVar1 < piVar13[1]) {
              *piVar13 = iVar1 + 1;
              (piVar13 + (long)iVar1 * 6 + 4)[0] = 0;
              (piVar13 + (long)iVar1 * 6 + 4)[1] = 0;
              (piVar13 + (long)iVar1 * 6 + 6)[0] = 0;
              (piVar13 + (long)iVar1 * 6 + 6)[1] = 0;
              *(undefined8 **)(piVar13 + (long)iVar1 * 6 + 2) = puVar5;
            }
            else {
              piVar13 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar13,puVar5);
            }
          }
          iVar11 = iVar11 + 1;
        } while (iVar11 < *(short *)(lVar10 + 0x36));
      }
      uVar7 = 0xe;
    }
    else {
      uVar7 = 0xe;
      if (*(char *)(lVar10 + 0x3f) != '\x01') {
        uVar7 = 0xf;
      }
      puVar5 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
      if (puVar5 != (undefined8 *)0x0) {
        puVar5[8] = 0;
        puVar5[1] = 0;
        *puVar5 = 0;
        puVar5[3] = 0;
        puVar5[2] = 0;
        *(undefined1 *)puVar5 = 0x4b;
        puVar5[5] = 0;
        puVar5[4] = 0;
        puVar5[7] = 0;
        puVar5[6] = 0;
        *(undefined2 *)((long)puVar5 + 0x32) = 0xffff;
        exprSetHeight(puVar5);
        if (*(int *)(*param_1 + 0x94) < *(int *)(puVar5 + 5)) {
          sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
        }
      }
      piVar13 = (int *)sqlite3ExprListAppendNew(*param_1,puVar5);
    }
  }
  else {
    if (*(short *)(param_3 + 0x5e) == 0) {
      piVar13 = (int *)0x0;
    }
    else {
      uVar12 = 0;
      piVar13 = (int *)0x0;
      do {
        sVar2 = *(short *)(*(long *)(param_3 + 8) + uVar12 * 2);
        puVar5 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
        if (puVar5 != (undefined8 *)0x0) {
          puVar5[8] = 0;
          puVar5[1] = 0;
          *puVar5 = 0;
          puVar5[3] = 0;
          puVar5[2] = 0;
          puVar5[5] = 0;
          puVar5[4] = 0;
          puVar5[7] = 0;
          puVar5[6] = 0;
          *(undefined1 *)puVar5 = 0x4b;
          *(undefined2 *)((long)puVar5 + 0x32) = 0xffff;
          exprSetHeight(puVar5);
          if (*(int *)(*param_1 + 0x94) < *(int *)(puVar5 + 5)) {
            sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
          }
          *(short *)(puVar5 + 6) = sVar2 + 1;
        }
        if (piVar13 == (int *)0x0) {
          piVar13 = (int *)sqlite3ExprListAppendNew(*param_1,puVar5);
        }
        else {
          iVar11 = *piVar13;
          if (iVar11 < piVar13[1]) {
            *piVar13 = iVar11 + 1;
            (piVar13 + (long)iVar11 * 6 + 4)[0] = 0;
            (piVar13 + (long)iVar11 * 6 + 4)[1] = 0;
            (piVar13 + (long)iVar11 * 6 + 6)[0] = 0;
            (piVar13 + (long)iVar11 * 6 + 6)[1] = 0;
            *(undefined8 **)(piVar13 + (long)iVar11 * 6 + 2) = puVar5;
          }
          else {
            piVar13 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar13,puVar5);
          }
        }
        uVar12 = uVar12 + 1;
      } while (uVar12 < *(ushort *)(param_3 + 0x5e));
    }
    uVar7 = 0xe;
    if (*(char *)(lVar10 + 0x3f) != '\x01') {
      uVar7 = 0xf;
    }
  }
  if ((param_4 != (int *)0x0) && (0 < *param_4)) {
    lVar10 = 0;
    lVar8 = 8;
    do {
      if (*(long *)((long)param_4 + lVar8) == 0) {
        uVar6 = 0;
        if (piVar13 == (int *)0x0) goto LAB_010deab4;
LAB_010deb04:
        iVar11 = *piVar13;
        if (iVar11 < piVar13[1]) {
          *piVar13 = iVar11 + 1;
          (piVar13 + (long)iVar11 * 6 + 4)[0] = 0;
          (piVar13 + (long)iVar11 * 6 + 4)[1] = 0;
          (piVar13 + (long)iVar11 * 6 + 6)[0] = 0;
          (piVar13 + (long)iVar11 * 6 + 6)[1] = 0;
          *(undefined8 *)(piVar13 + (long)iVar11 * 6 + 2) = uVar6;
        }
        else {
          piVar13 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar13);
        }
      }
      else {
        uVar6 = exprDup(lVar9,*(long *)((long)param_4 + lVar8),0,0);
        if (piVar13 != (int *)0x0) goto LAB_010deb04;
LAB_010deab4:
        piVar13 = (int *)sqlite3ExprListAppendNew(*param_1,uVar6);
      }
      lVar10 = lVar10 + 1;
      lVar8 = lVar8 + 0x18;
    } while (lVar10 < *param_4);
  }
  lVar3 = sqlite3SelectNew(param_1,piVar13,lVar3,uVar4,0,0,0,0x820000,0);
  if (lVar3 != 0) {
    *(uint *)(lVar3 + 4) = *(uint *)(lVar3 + 4) | 0x8000000;
  }
  local_70 = 0;
  local_7c = 0;
  uStack_78 = 0;
  if (param_3 == 0) {
    local_80 = 0xffffffff;
  }
  else {
    local_80 = (uint)*(ushort *)(param_3 + 0x5e);
  }
  local_88[0] = uVar7;
  local_84 = param_2;
  sqlite3Select(param_1,lVar3,local_88);
  if (lVar3 == 0) {
    return;
  }
  clearSelect(lVar9,lVar3,1);
  return;
}

