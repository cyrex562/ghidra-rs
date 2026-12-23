
/* WARNING: Removing unreachable block (ram,0x000101ec) */
/* WARNING: Removing unreachable block (ram,0x00010234) */
/* WARNING: Removing unreachable block (ram,0x0001023c) */

ulonglong count_chars(byte *param_1,uint param_2)

{
  int iVar1;
  uint uVar2;
  
  if (*param_1 == 0) {
    return (ulonglong)param_2 << 0x20;
  }
  iVar1 = 0;
  uVar2 = (uint)*param_1;
  do {
    param_1 = param_1 + 1;
    iVar1 = iVar1 + (uint)(uVar2 == (param_2 & 0xff));
    uVar2 = (uint)*param_1;
  } while (*param_1 != 0);
  return CONCAT44(param_2,iVar1) & 0xffffffffff;
}

