
void FUN_1400b8300(ulonglong *param_1)

{
  undefined8 *puVar1;
  int iVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  longlong lVar5;
  longlong lVar6;
  byte bVar7;
  longlong lVar8;
  undefined8 uVar9;
  int iVar10;
  longlong lVar11;
  longlong *plVar12;
  int iVar13;
  
  plVar12 = (longlong *)param_1[0x13];
  if (plVar12 != (longlong *)0x0) {
    uVar3 = param_1[2];
    uVar4 = *param_1;
    do {
      lVar11 = plVar12[2];
      lVar5 = *(longlong *)(uVar4 + 0x20);
      iVar2 = *(int *)((longlong)plVar12 + 0x14);
      if (*(char *)((longlong)param_1 + 0x1f) == '\0') {
        iVar13 = (int)param_1[7] + 1;
        *(int *)(param_1 + 7) = iVar13;
      }
      else {
        bVar7 = *(char *)((longlong)param_1 + 0x1f) - 1;
        *(byte *)((longlong)param_1 + 0x1f) = bVar7;
        iVar13 = *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200);
      }
      iVar10 = *(int *)(uVar3 + 0x98);
      lVar8 = (longlong)iVar10;
      if (iVar10 < *(int *)(uVar3 + 0x9c)) {
        *(int *)(uVar3 + 0x98) = iVar10 + 1;
        lVar6 = *(longlong *)(uVar3 + 0x90);
        *(undefined4 *)(lVar6 + lVar8 * 0x18) = 0x37;
        *(int *)(lVar6 + 4 + lVar8 * 0x18) = iVar2 + 2;
        *(int *)(lVar6 + 8 + lVar8 * 0x18) = iVar10 + 7;
        *(int *)(lVar6 + 0xc + lVar8 * 0x18) = iVar2;
        *(undefined8 *)(lVar6 + 0x10 + lVar8 * 0x18) = 0;
      }
      else {
        FUN_1400535b0(uVar3,0x37,iVar2 + 2,iVar10 + 7,iVar2);
      }
      FUN_1400741f0(param_1,0,(int)plVar12[2],
                    *(undefined8 **)
                     (*(longlong *)((longlong)(int)lVar11 * 0x20 + lVar5 + 0x18) + 0x68),0x65);
      iVar10 = *(int *)(uVar3 + 0x98);
      if (*(int *)(uVar3 + 0x9c) < iVar10 + 5) {
        uVar9 = FUN_140053640(uVar3);
        if ((int)uVar9 != 0) {
          return;
        }
        iVar10 = *(int *)(uVar3 + 0x98);
      }
      lVar5 = *(longlong *)(uVar3 + 0x90);
      lVar11 = (longlong)iVar10;
      *(undefined4 *)(lVar5 + lVar11 * 0x18) = 0x33;
      *(int *)(lVar5 + 8 + lVar11 * 0x18) = iVar10 + 2;
      *(undefined4 *)(lVar5 + 0xc + lVar11 * 0x18) = 0;
      *(undefined8 *)(lVar5 + 0x10 + lVar11 * 0x18) = 0;
      *(undefined1 *)(lVar5 + 0x18 + lVar11 * 0x18) = 0x7d;
      puVar1 = (undefined8 *)(lVar5 + 0x19 + lVar11 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
      *(undefined8 *)(lVar5 + 0x28 + lVar11 * 0x18) = 0;
      *(undefined4 *)(lVar5 + 0x30 + lVar11 * 0x18) = 0x5f;
      *(undefined4 *)(lVar5 + 0x38 + lVar11 * 0x18) = 2;
      *(undefined8 *)(lVar5 + 0x40 + lVar11 * 0x18) = 0;
      *(undefined1 *)(lVar5 + 0x48 + lVar11 * 0x18) = 0x7e;
      puVar1 = (undefined8 *)(lVar5 + 0x49 + lVar11 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
      *(undefined8 *)(lVar5 + 0x58 + lVar11 * 0x18) = 0;
      *(undefined1 *)(lVar5 + 0x60 + lVar11 * 0x18) = 0x78;
      puVar1 = (undefined8 *)(lVar5 + 0x61 + lVar11 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
      *(undefined8 *)(lVar5 + 0x70 + lVar11 * 0x18) = 0;
      *(int *)(uVar3 + 0x98) = *(int *)(uVar3 + 0x98) + 5;
      iVar10 = iVar2 + 1;
      *(int *)(lVar5 + 4 + lVar11 * 0x18) = iVar10;
      *(int *)(lVar5 + 0x20 + lVar11 * 0x18) = iVar10;
      *(int *)(lVar5 + 0x34 + lVar11 * 0x18) = iVar2 + -1;
      *(int *)(lVar5 + 0x3c + lVar11 * 0x18) = iVar13;
      *(int *)(lVar5 + 0x50 + lVar11 * 0x18) = iVar13;
      *(int *)(lVar5 + 0x54 + lVar11 * 0x18) = iVar10;
      *(undefined2 *)(lVar5 + 0x4a + lVar11 * 0x18) = 8;
      if (iVar13 != 0) {
        bVar7 = *(byte *)((longlong)param_1 + 0x1f);
        if ((ulonglong)bVar7 < 8) {
          *(byte *)((longlong)param_1 + 0x1f) = bVar7 + 1;
          *(int *)((longlong)param_1 + (ulonglong)bVar7 * 4 + 200) = iVar13;
        }
      }
      plVar12 = (longlong *)*plVar12;
    } while (plVar12 != (longlong *)0x0);
  }
  return;
}

