
bool FUN_14001c590(longlong param_1,char *param_2,int param_3)

{
  bool bVar1;
  byte *pbVar2;
  
  pbVar2 = (byte *)FUN_14001c3f0(param_1,param_2);
  if (pbVar2 == (byte *)0x0) {
    bVar1 = param_3 != 0;
  }
  else {
    bVar1 = FUN_14001c5d0(pbVar2,param_3 != 0);
  }
  return bVar1;
}

