
int sqlite3LogEstAdd(int param_1,int param_2)

{
  int iVar1;
  int iVar2;
  
  iVar1 = (int)(short)param_2;
  iVar2 = (int)(short)param_1;
  if ((short)param_1 < (short)param_2) {
    if (iVar1 <= iVar2 + 0x31) {
      if (iVar2 + 0x1f < iVar1) {
        return param_2 + 1;
      }
      return (uint)(byte)x_55[iVar1 - iVar2] + param_2;
    }
  }
  else {
    param_2 = param_1;
    if (iVar2 <= iVar1 + 0x31) {
      if (iVar2 <= iVar1 + 0x1f) {
        return (uint)(byte)x_55[iVar2 - iVar1] + param_1;
      }
      param_2 = param_1 + 1;
    }
  }
  return param_2;
}

