
undefined4 FUN_14002bea0(longlong param_1,int param_2)

{
  longlong lVar1;
  ulonglong uVar2;
  undefined4 *puVar3;
  undefined4 *puVar4;
  undefined4 uVar5;
  int iVar6;
  
  iVar6 = *(int *)(param_1 + 0x80);
  lVar1 = FUN_140002de0(*(longlong *)(param_1 + 0x78),(longlong)param_2 * 0x38);
  uVar5 = 7;
  if (lVar1 != 0) {
    uVar5 = 0;
    FUN_1400d1de0((undefined1 (*) [16])(lVar1 + (longlong)iVar6 * 0x38),0,
                  (longlong)(param_2 - iVar6) * 0x38);
    *(longlong *)(param_1 + 0x78) = lVar1;
    if (iVar6 < param_2) {
      puVar4 = (undefined4 *)(lVar1 + (longlong)iVar6 * 0x38 + 0x30);
      do {
        iVar6 = iVar6 + 1;
        uVar5 = *(undefined4 *)(param_1 + 0x20);
        puVar4[-6] = uVar5;
        if ((**(longlong **)(param_1 + 0x50) == 0) ||
           (uVar2 = *(ulonglong *)(param_1 + 0x60), (longlong)uVar2 < 1)) {
          uVar2 = (ulonglong)*(uint *)(param_1 + 0xb8);
        }
        *(ulonglong *)(puVar4 + -0xc) = uVar2;
        puVar4[-5] = *(undefined4 *)(param_1 + 0x3c);
        puVar3 = (undefined4 *)FUN_140002c10(0x200);
        if (puVar3 == (undefined4 *)0x0) {
          *(undefined8 *)(puVar4 + -8) = 0;
          puVar4[-4] = 1;
          return 7;
        }
        FUN_1400d1de0((undefined1 (*) [16])(puVar3 + 1),0,0x1fc);
        *puVar3 = uVar5;
        *(undefined4 **)(puVar4 + -8) = puVar3;
        puVar4[-4] = 1;
        lVar1 = *(longlong *)(param_1 + 0x120);
        if (lVar1 != 0) {
          puVar4[-3] = *(undefined4 *)(lVar1 + 0x58);
          puVar4[-2] = *(undefined4 *)(lVar1 + 0x60);
          puVar4[-1] = *(undefined4 *)(lVar1 + 100);
          *puVar4 = *(undefined4 *)(lVar1 + 0x88);
        }
        *(int *)(param_1 + 0x80) = iVar6;
        puVar4 = puVar4 + 0xe;
      } while (iVar6 != param_2);
      uVar5 = 0;
    }
  }
  return uVar5;
}

