
undefined8 FUN_14000cfc0(longlong param_1)

{
  short sVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  
  sVar1 = *(short *)(param_1 + 0x20);
  if (0 < sVar1) {
    lVar2 = *(longlong *)(param_1 + 0x88);
    lVar4 = 0;
    lVar3 = 0;
    do {
      if (((*(byte *)(lVar2 + 9 + lVar4) & 0x24) != 0) || (*(int *)(lVar2 + 0x20 + lVar4) != 0)) {
        FUN_140032b50((longlong *)(lVar2 + lVar4));
        lVar2 = *(longlong *)(param_1 + 0x88);
        sVar1 = *(short *)(param_1 + 0x20);
      }
      *(undefined2 *)(lVar2 + 8 + lVar4) = 1;
      lVar3 = lVar3 + 1;
      lVar4 = lVar4 + 0x38;
    } while (lVar3 < sVar1);
  }
  if (*(int *)(param_1 + 0x11c) != 0) {
    *(uint *)(param_1 + 0xd0) = *(uint *)(param_1 + 0xd0) & 0xfffffffc | 1;
  }
  return 0;
}

