
void FUN_14004b6d0(longlong param_1,char *param_2,int *param_3)

{
  byte bVar1;
  longlong lVar2;
  longlong lVar3;
  undefined8 *puVar4;
  ushort uVar5;
  int iVar6;
  undefined8 uVar7;
  ulonglong uVar8;
  undefined8 *puVar9;
  
  if (*param_3 == 0) {
    lVar2 = *(longlong *)(param_1 + 0x48);
    lVar3 = *(longlong *)(param_1 + 0x50);
    puVar4 = *(undefined8 **)(param_2 + 0x50);
    bVar1 = *(byte *)(param_1 + 9);
    iVar6 = *(int *)(param_2 + 4);
    uVar5 = *(ushort *)(lVar3 + 5 + (ulonglong)bVar1);
    uVar5 = uVar5 << 8 | uVar5 >> 8;
    FUN_1400d2d90((undefined8 *)((longlong)puVar4 + (ulonglong)uVar5),
                  (undefined8 *)(lVar3 + (ulonglong)uVar5),
                  (ulonglong)(*(int *)(lVar2 + 0x38) - (uint)uVar5));
    puVar9 = (undefined8 *)((longlong)puVar4 + 100);
    if (iVar6 != 1) {
      puVar9 = puVar4;
    }
    FUN_1400d2d90(puVar9,(undefined8 *)(lVar3 + (ulonglong)bVar1),
                  (ulonglong)*(ushort *)(param_1 + 0x12) +
                  (ulonglong)*(ushort *)(param_1 + 0x18) * 2);
    *param_2 = '\0';
    uVar7 = FUN_140028e20(param_2);
    iVar6 = (int)uVar7;
    if ((iVar6 == 0) && (iVar6 = FUN_140047f50((longlong)param_2), iVar6 == 0)) {
      if (*(char *)(lVar2 + 0x21) == '\0') {
        return;
      }
      uVar8 = FUN_14002f130(param_2);
      iVar6 = (int)uVar8;
    }
    *param_3 = iVar6;
  }
  return;
}

