
void FUN_140001bd0(longlong param_1)

{
  longlong lVar1;
  undefined1 uVar2;
  ulonglong uVar3;
  longlong lVar4;
  ulonglong uVar5;
  
  uVar3 = FUN_140003350(param_1);
  uVar5 = uVar3 >> 1;
  if (uVar5 != 0) {
    lVar1 = param_1 + uVar3;
    if (uVar5 == 1) {
      uVar3 = 0;
    }
    else {
      lVar4 = uVar3 - 1;
      uVar3 = 0;
      do {
        uVar2 = *(undefined1 *)(param_1 + uVar3);
        *(undefined1 *)(param_1 + uVar3) = *(undefined1 *)(param_1 + lVar4);
        *(undefined1 *)(param_1 + lVar4) = uVar2;
        uVar2 = *(undefined1 *)(param_1 + 1 + uVar3);
        *(undefined1 *)(param_1 + 1 + uVar3) = *(undefined1 *)(lVar1 + (uVar3 ^ 0xfffffffffffffffe))
        ;
        *(undefined1 *)(lVar1 + (uVar3 ^ 0xfffffffffffffffe)) = uVar2;
        uVar3 = uVar3 + 2;
        lVar4 = lVar4 + -2;
      } while ((uVar5 & 0xfffffffffffffffe) != uVar3);
      if ((uVar5 & 1) == 0) {
        return;
      }
    }
    uVar2 = *(undefined1 *)(param_1 + uVar3);
    *(undefined1 *)(param_1 + uVar3) = *(undefined1 *)(lVar1 + ~uVar3);
    *(undefined1 *)(lVar1 + ~uVar3) = uVar2;
  }
  return;
}

