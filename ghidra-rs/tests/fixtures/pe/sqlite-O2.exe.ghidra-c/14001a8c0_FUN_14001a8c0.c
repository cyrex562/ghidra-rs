
uint FUN_14001a8c0(longlong *param_1,ulonglong *param_2)

{
  uint uVar1;
  bool bVar2;
  uint uVar3;
  ulonglong uVar4;
  longlong lVar5;
  
  uVar1 = *(uint *)((longlong)param_1 + 0x2c);
  lVar5 = *(longlong *)(param_1[4] + 0x18);
  *(undefined1 *)(param_1 + 0xc) = *(undefined1 *)(lVar5 + 0x71);
  if (((*(byte *)(lVar5 + 0x72) & 1) != 0) ||
     (uVar3 = FUN_140043ae0(param_1,0,param_2,(longlong *)0x0), uVar3 == 0)) {
    uVar4 = (ulonglong)(int)param_1[5];
    if (1 < (longlong)uVar4) {
      lVar5 = uVar4 * 0x20 + -8;
      do {
        if (((*(byte *)(*(longlong *)(param_1[4] + lVar5) + 0x72) & 1) == 0) &&
           (uVar3 = FUN_140043ae0(param_1,(ulonglong)((int)uVar4 - 1),param_2,(longlong *)0x0),
           uVar3 != 0)) {
          return uVar3;
        }
        lVar5 = lVar5 + -0x20;
        bVar2 = 2 < uVar4;
        uVar4 = uVar4 - 1;
      } while (bVar2);
    }
    uVar3 = 0;
    if ((uVar1 & 1) == 0) {
      *(byte *)((longlong)param_1 + 0x2c) = *(byte *)((longlong)param_1 + 0x2c) & 0xfe;
    }
  }
  return uVar3;
}

