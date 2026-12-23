
void datetimeFunc(undefined8 param_1)

{
  int iVar1;
  undefined1 auStack_b4 [100];
  undefined1 auStack_50 [8];
  undefined4 local_48;
  undefined4 uStack_44;
  undefined4 local_40;
  undefined4 uStack_3c;
  undefined4 local_38;
  double local_30;
  
  iVar1 = isDate();
  if (iVar1 == 0) {
    computeYMD_HMS(auStack_50);
    sqlite3_snprintf(100,auStack_b4,"%04d-%02d-%02d %02d:%02d:%02d",local_48,uStack_44,local_40,
                     uStack_3c,local_38,(int)local_30);
    setResultStrOrError(param_1,auStack_b4,0xffffffff,1,0xffffffffffffffff);
  }
  return;
}

