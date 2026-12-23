
/* classify */

int __cdecl classify(uint param_1)

{
  int iVar1;
  
  iVar1 = -1;
  if (param_1 < 7) {
    iVar1 = param_1 * 0xb + 10;
  }
  return iVar1;
}

