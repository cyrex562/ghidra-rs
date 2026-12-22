
void sqlite3VdbeResolveLabel(long param_1,uint param_2)

{
  long lVar1;
  
  lVar1 = *(long *)(param_1 + 0x18);
  if (*(int *)(lVar1 + 0x44) + *(int *)(lVar1 + 0x48) < 0) {
    resizeResolveLabel(lVar1,param_1,~param_2);
    return;
  }
  *(undefined4 *)(*(long *)(lVar1 + 0x50) + (long)(int)~param_2 * 4) =
       *(undefined4 *)(param_1 + 0x98);
  return;
}

