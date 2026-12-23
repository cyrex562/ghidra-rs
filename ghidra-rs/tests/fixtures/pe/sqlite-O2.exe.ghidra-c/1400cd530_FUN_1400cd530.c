
void FUN_1400cd530(longlong *param_1,uint param_2,undefined8 *param_3)

{
  bool bVar1;
  undefined7 extraout_var;
  undefined8 local_b8 [14];
  ulonglong local_48;
  uint local_40;
  
  bVar1 = FUN_1400cdd60(param_1,param_2,param_3,&local_48);
  if ((int)CONCAT71(extraout_var,bVar1) == 0) {
    FUN_1400cf880(&local_48);
    FUN_140005f30(100,(longlong)local_b8,(undefined1 (*) [16])"%04d-%02d-%02d %02d:%02d:%02d",
                  (double)(ulonglong)local_40);
    FUN_14000d700(param_1,local_b8,-1,'\x01',(undefined *)0xffffffffffffffff);
  }
  return;
}

