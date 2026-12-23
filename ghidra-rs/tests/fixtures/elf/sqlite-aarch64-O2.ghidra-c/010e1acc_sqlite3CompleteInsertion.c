
void sqlite3CompleteInsertion
               (long param_1,long param_2,undefined4 param_3,int param_4,undefined4 param_5,
               long param_6,int param_7,int param_8,int param_9)

{
  int iVar1;
  undefined4 uVar2;
  char cVar3;
  ushort uVar4;
  int iVar5;
  ushort uVar6;
  long lVar7;
  undefined4 *puVar8;
  long *plVar9;
  long lVar10;
  ulong uVar11;
  ushort uVar12;
  
  lVar10 = *(long *)(param_2 + 0x10);
  plVar9 = *(long **)(param_1 + 0x10);
  if (lVar10 == 0) {
    uVar11 = 0;
  }
  else {
    uVar6 = 0;
    if (param_9 != 0) {
      uVar6 = 0x10;
    }
    uVar11 = 0;
    do {
      iVar5 = *(int *)(param_6 + uVar11 * 4);
      if (iVar5 != 0) {
        if (*(long *)(lVar10 + 0x48) != 0) {
          iVar1 = (int)plVar9[0x13];
          if (iVar1 < *(int *)((long)plVar9 + 0x9c)) {
            puVar8 = (undefined4 *)(plVar9[0x12] + (long)iVar1 * 0x18);
            *(int *)(plVar9 + 0x13) = iVar1 + 1;
            *puVar8 = 0x32;
            puVar8[1] = iVar5;
            puVar8[2] = iVar1 + 2;
            puVar8[3] = 0;
            *(undefined8 *)(puVar8 + 4) = 0;
          }
          else {
            growOp3(plVar9,0x32,iVar5,iVar1 + 2,0);
          }
        }
        uVar12 = uVar6;
        if (((*(ushort *)(lVar10 + 99) & 3) == 2) && ((*(byte *)(param_2 + 0x30) & 0x80) != 0)) {
          uVar12 = (ushort)param_7 & 2 | uVar6 | 1;
        }
        iVar5 = (int)plVar9[0x13];
        iVar1 = *(int *)(param_6 + uVar11 * 4);
        lVar7 = 0x60;
        if ((*(ushort *)(lVar10 + 99) & 8) != 0) {
          lVar7 = 0x5e;
        }
        uVar4 = *(ushort *)(lVar10 + lVar7);
        if (iVar5 < *(int *)((long)plVar9 + 0x9c)) {
          puVar8 = (undefined4 *)(plVar9[0x12] + (long)iVar5 * 0x18);
          *(int *)(plVar9 + 0x13) = iVar5 + 1;
          *puVar8 = 0x88;
          puVar8[1] = param_4;
          puVar8[2] = iVar1;
          puVar8[3] = iVar1 + 1;
          *(undefined8 *)(puVar8 + 4) = 0;
        }
        else {
          iVar5 = growOp3(plVar9,0x88,param_4);
        }
        if (*(char *)(*plVar9 + 99) == '\0') {
          lVar7 = plVar9[0x12] + (long)iVar5 * 0x18;
          *(undefined1 *)(lVar7 + 1) = 0xfd;
          *(uint *)(lVar7 + 0x10) = (uint)uVar4;
        }
        if (0 < (int)*(uint *)(plVar9 + 0x13)) {
          *(ushort *)(plVar9[0x12] + (ulong)*(uint *)(plVar9 + 0x13) * 0x18 + -0x16) = uVar12;
        }
      }
      lVar10 = *(long *)(lVar10 + 0x28);
      uVar11 = uVar11 + 1;
      param_4 = param_4 + 1;
    } while (lVar10 != 0);
    uVar11 = uVar11 & 0xffffffff;
  }
  if (-1 < *(char *)(param_2 + 0x30)) {
    uVar2 = *(undefined4 *)(param_6 + uVar11 * 4);
    uVar6 = 0x21;
    if (param_7 != 0) {
      uVar6 = (ushort)param_7 | 1;
    }
    if (*(char *)(param_1 + 0x1e) != '\0') {
      uVar6 = 0;
    }
    if (param_8 != 0) {
      uVar6 = uVar6 | 8;
    }
    iVar5 = (int)plVar9[0x13];
    if (param_9 != 0) {
      uVar6 = uVar6 | 0x10;
    }
    if (iVar5 < *(int *)((long)plVar9 + 0x9c)) {
      puVar8 = (undefined4 *)(plVar9[0x12] + (long)iVar5 * 0x18);
      *(int *)(plVar9 + 0x13) = iVar5 + 1;
      *puVar8 = 0x7e;
      puVar8[1] = param_3;
      puVar8[2] = uVar2;
      puVar8[3] = param_5;
      *(undefined8 *)(puVar8 + 4) = 0;
      cVar3 = *(char *)(param_1 + 0x1e);
    }
    else {
      growOp3(plVar9,0x7e);
      cVar3 = *(char *)(param_1 + 0x1e);
    }
    if ((cVar3 == '\0') && (*(char *)(*plVar9 + 99) == '\0')) {
      lVar10 = plVar9[0x12] + (long)(int)plVar9[0x13] * 0x18;
      *(undefined1 *)(lVar10 + -0x17) = 0xfa;
      *(long *)(lVar10 + -8) = param_2;
    }
    if (0 < (int)*(uint *)(plVar9 + 0x13)) {
      *(ushort *)(plVar9[0x12] + (ulong)*(uint *)(plVar9 + 0x13) * 0x18 + -0x16) = uVar6 & 0xff;
    }
  }
  return;
}

