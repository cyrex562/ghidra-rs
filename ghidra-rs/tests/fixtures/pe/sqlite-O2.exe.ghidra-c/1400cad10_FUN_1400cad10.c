
bool FUN_1400cad10(longlong *param_1,longlong param_2)

{
  bool bVar1;
  
  bVar1 = (*(ushort *)(param_2 + 6) & 0x420) != 0;
  if (!bVar1) {
    FUN_14008a4b0(param_1,param_2);
  }
  return bVar1;
}

