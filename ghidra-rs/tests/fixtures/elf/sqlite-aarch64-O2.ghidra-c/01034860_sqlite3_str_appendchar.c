
void sqlite3_str_appendchar(long param_1,int param_2,undefined1 param_3)

{
  uint uVar1;
  uint uVar2;
  
  if ((long)(ulong)*(uint *)(param_1 + 0x10) <=
      (long)((ulong)*(uint *)(param_1 + 0x18) + (long)param_2)) {
    param_2 = sqlite3StrAccumEnlarge(param_1);
  }
  if (0 < param_2) {
    uVar2 = param_2 + 1;
    do {
      uVar1 = *(uint *)(param_1 + 0x18);
      uVar2 = uVar2 - 1;
      *(uint *)(param_1 + 0x18) = uVar1 + 1;
      *(undefined1 *)(*(long *)(param_1 + 8) + (ulong)uVar1) = param_3;
    } while (1 < uVar2);
  }
  return;
}

