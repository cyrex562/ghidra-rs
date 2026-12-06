
void FUN_140002240(longlong param_1)

{
  undefined1 uVar1;
  ulonglong uVar2;
  ulonglong local_20;
  
  uVar2 = FUN_140003ce0(param_1);
  for (local_20 = 0; local_20 < uVar2 >> 1; local_20 = local_20 + 1) {
    uVar1 = *(undefined1 *)(param_1 + local_20);
    *(undefined1 *)(param_1 + local_20) = *(undefined1 *)(param_1 + ((uVar2 - 1) - local_20));
    *(undefined1 *)(param_1 + ((uVar2 - 1) - local_20)) = uVar1;
  }
  return;
}

