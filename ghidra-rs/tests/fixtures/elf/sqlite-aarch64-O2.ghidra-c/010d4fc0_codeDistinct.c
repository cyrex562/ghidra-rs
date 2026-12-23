
int codeDistinct(long param_1,int param_2,int param_3,int param_4,uint *param_5,int param_6)

{
  byte bVar1;
  int iVar2;
  uint uVar3;
  int iVar4;
  long lVar5;
  undefined8 uVar6;
  int iVar7;
  uint uVar8;
  long lVar9;
  undefined4 *puVar10;
  ulong uVar11;
  long *plVar12;
  uint *puVar13;
  ulong uVar14;
  int iVar15;
  
  if (param_2 == 1) {
    param_3 = 0;
  }
  else {
    uVar3 = *param_5;
    plVar12 = *(long **)(param_1 + 0x10);
    if (param_2 == 2) {
      uVar8 = *(uint *)(plVar12 + 0x13);
      param_3 = *(int *)(param_1 + 0x38) + 1;
      *(uint *)(param_1 + 0x38) = *(int *)(param_1 + 0x38) + uVar3;
      if ((int)uVar3 < 1) {
        uVar14 = (ulong)(uVar3 - 1);
      }
      else {
        uVar11 = 0;
        iVar2 = uVar8 + uVar3;
        uVar14 = (ulong)(uVar3 - 1);
        puVar13 = param_5 + 2;
        iVar15 = param_3;
        iVar4 = param_6;
        do {
          lVar5 = sqlite3ExprCollSeq(param_1,*(undefined8 *)puVar13);
          iVar7 = (int)plVar12[0x13];
          if (uVar11 < uVar14) {
            if (*(int *)((long)plVar12 + 0x9c) <= iVar7) {
              uVar6 = 0x34;
              iVar7 = iVar2;
              goto LAB_010d50e8;
            }
            puVar10 = (undefined4 *)(plVar12[0x12] + (long)iVar7 * 0x18);
            *(int *)(plVar12 + 0x13) = iVar7 + 1;
            *puVar10 = 0x34;
            puVar10[1] = iVar4;
            iVar7 = iVar2;
LAB_010d50c0:
            puVar10[2] = iVar7;
            puVar10[3] = iVar15;
            *(undefined8 *)(puVar10 + 4) = 0;
          }
          else {
            if (iVar7 < *(int *)((long)plVar12 + 0x9c)) {
              puVar10 = (undefined4 *)(plVar12[0x12] + (long)iVar7 * 0x18);
              *(int *)(plVar12 + 0x13) = iVar7 + 1;
              *puVar10 = 0x35;
              puVar10[1] = iVar4;
              iVar7 = param_4;
              goto LAB_010d50c0;
            }
            uVar6 = 0x35;
            iVar7 = param_4;
LAB_010d50e8:
            growOp3(plVar12,uVar6,iVar4,iVar7,iVar15);
          }
          if (*(char *)(*plVar12 + 99) == '\0') {
            lVar9 = plVar12[0x12] + (long)(int)plVar12[0x13] * 0x18;
            if (*(char *)(lVar9 + -0x17) == '\0') {
              if (lVar5 != 0) {
                *(long *)(lVar9 + -8) = lVar5;
                *(undefined1 *)(lVar9 + -0x17) = 0xfe;
              }
            }
            else {
              vdbeChangeP4Full(plVar12,lVar9 + -0x18,lVar5,0xfffffffe);
            }
          }
          uVar8 = *(uint *)(plVar12 + 0x13);
          if (0 < (int)uVar8) {
            *(undefined2 *)(plVar12[0x12] + (ulong)uVar8 * 0x18 + -0x16) = 0x80;
          }
          uVar11 = uVar11 + 1;
          iVar15 = iVar15 + 1;
          iVar4 = iVar4 + 1;
          puVar13 = puVar13 + 6;
        } while (uVar3 != uVar11);
      }
      if ((int)uVar8 < *(int *)((long)plVar12 + 0x9c)) {
        puVar10 = (undefined4 *)(plVar12[0x12] + (long)(int)uVar8 * 0x18);
        *(uint *)(plVar12 + 0x13) = uVar8 + 1;
        *puVar10 = 0x4e;
        puVar10[1] = param_6;
        puVar10[2] = param_3;
        puVar10[3] = (int)uVar14;
        *(undefined8 *)(puVar10 + 4) = 0;
      }
      else {
        growOp3(plVar12,0x4e,param_6,param_3,uVar14);
      }
    }
    else {
      if (*(char *)(param_1 + 0x1f) == '\0') {
        iVar15 = *(int *)(param_1 + 0x38) + 1;
        *(int *)(param_1 + 0x38) = iVar15;
      }
      else {
        bVar1 = *(char *)(param_1 + 0x1f) - 1;
        *(byte *)(param_1 + 0x1f) = bVar1;
        iVar15 = *(int *)(param_1 + (ulong)bVar1 * 4 + 200);
      }
      iVar4 = (int)plVar12[0x13];
      if (iVar4 < *(int *)((long)plVar12 + 0x9c)) {
        puVar10 = (undefined4 *)(plVar12[0x12] + (long)iVar4 * 0x18);
        *(int *)(plVar12 + 0x13) = iVar4 + 1;
        *puVar10 = 0x1f;
        puVar10[1] = param_3;
        puVar10[2] = param_4;
        puVar10[3] = param_6;
        *(undefined8 *)(puVar10 + 4) = 0;
      }
      else {
        iVar4 = growOp3(plVar12,0x1f,param_3,param_4,param_6);
      }
      if (*(char *)(*plVar12 + 99) == '\0') {
        lVar5 = plVar12[0x12] + (long)iVar4 * 0x18;
        *(undefined1 *)(lVar5 + 1) = 0xfd;
        *(uint *)(lVar5 + 0x10) = uVar3;
      }
      iVar4 = (int)plVar12[0x13];
      if (iVar4 < *(int *)((long)plVar12 + 0x9c)) {
        puVar10 = (undefined4 *)(plVar12[0x12] + (long)iVar4 * 0x18);
        *(int *)(plVar12 + 0x13) = iVar4 + 1;
        *puVar10 = 0x5f;
        puVar10[1] = param_6;
        puVar10[2] = uVar3;
        puVar10[3] = iVar15;
        *(undefined8 *)(puVar10 + 4) = 0;
      }
      else {
        growOp3(plVar12,0x5f,param_6,(ulong)uVar3,iVar15);
      }
      iVar4 = (int)plVar12[0x13];
      if (iVar4 < *(int *)((long)plVar12 + 0x9c)) {
        puVar10 = (undefined4 *)(plVar12[0x12] + (long)iVar4 * 0x18);
        *(int *)(plVar12 + 0x13) = iVar4 + 1;
        *puVar10 = 0x88;
        puVar10[1] = param_3;
        puVar10[2] = iVar15;
        puVar10[3] = param_6;
        *(undefined8 *)(puVar10 + 4) = 0;
      }
      else {
        iVar4 = growOp3(plVar12,0x88,param_3,iVar15,param_6);
      }
      if (*(char *)(*plVar12 + 99) == '\0') {
        lVar5 = plVar12[0x12] + (long)iVar4 * 0x18;
        *(undefined1 *)(lVar5 + 1) = 0xfd;
        *(uint *)(lVar5 + 0x10) = uVar3;
      }
      if (0 < (int)*(uint *)(plVar12 + 0x13)) {
        *(undefined2 *)(plVar12[0x12] + (ulong)*(uint *)(plVar12 + 0x13) * 0x18 + -0x16) = 0x10;
      }
      if (iVar15 != 0) {
        bVar1 = *(byte *)(param_1 + 0x1f);
        if (bVar1 < 8) {
          *(byte *)(param_1 + 0x1f) = bVar1 + 1;
          *(int *)(param_1 + (ulong)bVar1 * 4 + 200) = iVar15;
        }
      }
    }
  }
  return param_3;
}

