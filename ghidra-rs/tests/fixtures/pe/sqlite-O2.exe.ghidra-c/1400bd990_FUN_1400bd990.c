
void FUN_1400bd990(longlong param_1,longlong param_2,undefined4 param_3,int param_4,
                  undefined4 param_5,longlong param_6,int param_7,int param_8,int param_9)

{
  char cVar1;
  ushort uVar2;
  int iVar3;
  undefined4 uVar4;
  longlong *plVar5;
  int iVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  ushort uVar10;
  byte bVar11;
  ulonglong uVar12;
  byte bVar13;
  
  plVar5 = *(longlong **)(param_1 + 0x10);
  lVar8 = *(longlong *)(param_2 + 0x10);
  if (lVar8 == 0) {
    uVar12 = 0;
  }
  else {
    bVar13 = (param_9 != 0) << 4;
    uVar12 = 0;
    do {
      iVar3 = *(int *)(param_6 + uVar12 * 4);
      if (iVar3 != 0) {
        if (*(longlong *)(lVar8 + 0x48) != 0) {
          iVar6 = (int)plVar5[0x13];
          lVar7 = (longlong)iVar6;
          if (iVar6 < *(int *)((longlong)plVar5 + 0x9c)) {
            *(int *)(plVar5 + 0x13) = iVar6 + 1;
            lVar9 = plVar5[0x12];
            *(undefined4 *)(lVar9 + lVar7 * 0x18) = 0x32;
            *(int *)(lVar9 + 4 + lVar7 * 0x18) = iVar3;
            *(int *)(lVar9 + 8 + lVar7 * 0x18) = iVar6 + 2;
            *(undefined4 *)(lVar9 + 0xc + lVar7 * 0x18) = 0;
            *(undefined8 *)(lVar9 + 0x10 + lVar7 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar5,0x32,iVar3,iVar6 + 2,0);
          }
        }
        uVar10 = (ushort)bVar13;
        if (((*(uint *)(lVar8 + 100) & 3) == 2) &&
           (uVar10 = (ushort)(byte)((byte)param_7 & 2 | bVar13 | 1),
           (*(byte *)(param_2 + 0x30) & 0x80) == 0)) {
          uVar10 = (ushort)bVar13;
        }
        iVar3 = *(int *)(param_6 + uVar12 * 4);
        uVar2 = *(ushort *)(lVar8 + 0x5e + (ulonglong)((*(uint *)(lVar8 + 100) & 8) == 0) * 2);
        iVar6 = (int)plVar5[0x13];
        if (iVar6 < *(int *)((longlong)plVar5 + 0x9c)) {
          lVar9 = (longlong)iVar6;
          *(int *)(plVar5 + 0x13) = iVar6 + 1;
          lVar7 = plVar5[0x12];
          *(undefined4 *)(lVar7 + lVar9 * 0x18) = 0x88;
          *(int *)(lVar7 + 4 + lVar9 * 0x18) = param_4 + (int)uVar12;
          *(int *)(lVar7 + 8 + lVar9 * 0x18) = iVar3;
          *(int *)(lVar7 + 0xc + lVar9 * 0x18) = iVar3 + 1;
          *(undefined8 *)(lVar7 + 0x10 + lVar9 * 0x18) = 0;
        }
        else {
          iVar6 = FUN_1400535b0((longlong)plVar5,0x88,param_4 + (int)uVar12,iVar3,iVar3 + 1);
        }
        if (*(char *)(*plVar5 + 99) == '\0') {
          lVar7 = plVar5[0x12];
          *(undefined1 *)(lVar7 + 1 + (longlong)iVar6 * 0x18) = 0xfd;
          *(uint *)(lVar7 + 0x10 + (longlong)iVar6 * 0x18) = (uint)uVar2;
        }
        if (0 < (longlong)(int)plVar5[0x13]) {
          *(ushort *)(plVar5[0x12] + -0x16 + (longlong)(int)plVar5[0x13] * 0x18) = uVar10;
        }
      }
      uVar12 = uVar12 + 1;
      lVar8 = *(longlong *)(lVar8 + 0x28);
    } while (lVar8 != 0);
    uVar12 = uVar12 & 0xffffffff;
  }
  if ((*(byte *)(param_2 + 0x30) & 0x80) == 0) {
    bVar13 = 0x21;
    if (param_7 != 0) {
      bVar13 = (byte)param_7 | 1;
    }
    bVar11 = 0;
    if (*(char *)(param_1 + 0x1e) == '\0') {
      bVar11 = bVar13;
    }
    bVar13 = bVar11 | 8;
    if (param_8 == 0) {
      bVar13 = bVar11;
    }
    bVar11 = bVar13 | 0x10;
    if (param_9 == 0) {
      bVar11 = bVar13;
    }
    uVar4 = *(undefined4 *)(param_6 + uVar12 * 4);
    iVar3 = (int)plVar5[0x13];
    lVar8 = (longlong)iVar3;
    if (iVar3 < *(int *)((longlong)plVar5 + 0x9c)) {
      *(int *)(plVar5 + 0x13) = iVar3 + 1;
      lVar7 = plVar5[0x12];
      *(undefined4 *)(lVar7 + lVar8 * 0x18) = 0x7e;
      *(undefined4 *)(lVar7 + 4 + lVar8 * 0x18) = param_3;
      *(undefined4 *)(lVar7 + 8 + lVar8 * 0x18) = uVar4;
      *(undefined4 *)(lVar7 + 0xc + lVar8 * 0x18) = param_5;
      *(undefined8 *)(lVar7 + 0x10 + lVar8 * 0x18) = 0;
      cVar1 = *(char *)(param_1 + 0x1e);
    }
    else {
      FUN_1400535b0((longlong)plVar5,0x7e,param_3,uVar4,param_5);
      cVar1 = *(char *)(param_1 + 0x1e);
    }
    if ((cVar1 == '\0') && (*(char *)(*plVar5 + 99) == '\0')) {
      lVar8 = plVar5[0x12];
      lVar7 = plVar5[0x13];
      *(undefined1 *)(lVar8 + -0x17 + (longlong)(int)lVar7 * 0x18) = 0xfa;
      *(longlong *)(lVar8 + -8 + (longlong)(int)lVar7 * 0x18) = param_2;
    }
    if (0 < (longlong)(int)plVar5[0x13]) {
      *(ushort *)(plVar5[0x12] + -0x16 + (longlong)(int)plVar5[0x13] * 0x18) = (ushort)bVar11;
    }
  }
  return;
}

