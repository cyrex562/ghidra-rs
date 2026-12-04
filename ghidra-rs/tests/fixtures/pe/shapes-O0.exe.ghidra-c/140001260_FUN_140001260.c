
void FUN_140001260(longlong param_1,longlong param_2)

{
  char cVar1;
  ulonglong uVar2;
  ulonglong local_28;
  
  uVar2 = FUN_140002d80(param_2);
  for (local_28 = 0; local_28 <= uVar2; local_28 = local_28 + 1) {
    if ((*(char *)(param_2 + local_28) < 'a') || ('z' < *(char *)(param_2 + local_28))) {
      cVar1 = *(char *)(param_2 + local_28);
    }
    else {
      cVar1 = *(char *)(param_2 + local_28) + -0x20;
    }
    *(char *)(param_1 + local_28) = cVar1;
  }
  return;
}

