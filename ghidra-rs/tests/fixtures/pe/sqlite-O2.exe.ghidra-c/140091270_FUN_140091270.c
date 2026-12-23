
undefined8 * FUN_140091270(ulonglong *param_1,uint *param_2,uint param_3,int param_4)

{
  uint uVar1;
  ulonglong uVar2;
  int iVar3;
  undefined8 *puVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  int iVar7;
  uint *puVar8;
  longlong lVar9;
  
  uVar2 = *param_1;
  uVar1 = *param_2;
  iVar7 = uVar1 - param_3;
  uVar6 = (ulonglong)((iVar7 + param_4) * 9 + 1);
  puVar4 = FUN_14001cfd0(uVar2,uVar6 + 0x28);
  if (puVar4 == (undefined8 *)0x0) {
    if ((*(char *)(uVar2 + 99) == '\0') && (*(char *)(uVar2 + 100) == '\0')) {
      *(undefined1 *)(uVar2 + 99) = 1;
      if (0 < *(int *)(uVar2 + 0xe4)) {
        *(undefined4 *)(uVar2 + 0x198) = 1;
      }
      *(int *)(uVar2 + 0x1a0) = *(int *)(uVar2 + 0x1a0) + 1;
      *(undefined2 *)(uVar2 + 0x1a4) = 0;
      if (*(longlong *)(uVar2 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(uVar2 + 0x160) + 0x18) = 7;
      }
    }
  }
  else {
    iVar3 = iVar7 + param_4 + 1;
    puVar4[3] = puVar4 + (longlong)iVar3 + 4;
    *(short *)((longlong)puVar4 + 6) = (short)iVar7;
    *(short *)(puVar4 + 1) = (short)iVar3;
    *(undefined1 *)((longlong)puVar4 + 4) = *(undefined1 *)(uVar2 + 0x60);
    puVar4[2] = uVar2;
    *(undefined4 *)puVar4 = 1;
    FUN_1400d1de0((undefined1 (*) [16])(puVar4 + 5),0,uVar6);
    if ((int)param_3 < (int)uVar1) {
      puVar8 = param_2 + (ulonglong)param_3 * 8 + 2;
      lVar9 = 0;
      do {
        puVar5 = FUN_140055ee0(param_1,*(byte **)puVar8);
        if (puVar5 == (undefined8 *)0x0) {
          puVar5 = *(undefined8 **)(*param_1 + 0x10);
        }
        puVar4[lVar9 + 4] = puVar5;
        *(char *)(puVar4[3] + lVar9) = (char)puVar8[4];
        puVar8 = puVar8 + 8;
        lVar9 = lVar9 + 1;
      } while ((ulonglong)uVar1 - (ulonglong)param_3 != lVar9);
    }
  }
  return puVar4;
}

