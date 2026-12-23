
void FUN_140025c40(longlong param_1,uint param_2,longlong param_3)

{
  uint uVar1;
  
  do {
    if (((*(uint *)(param_1 + 0x30) < 7) && ((0x61U >> (*(uint *)(param_1 + 0x30) & 0x1f) & 1) != 0)
        ) && (param_2 < *(uint *)(param_1 + 0x18))) {
      uVar1 = FUN_14000b650(param_1,(ulonglong)param_2,param_3,1);
      if (uVar1 != 0) {
        *(uint *)(param_1 + 0x30) = uVar1;
      }
    }
    param_1 = *(longlong *)(param_1 + 0x40);
  } while (param_1 != 0);
  return;
}

