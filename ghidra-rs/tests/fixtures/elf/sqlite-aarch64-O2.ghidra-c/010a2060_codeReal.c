
void codeReal(undefined8 *param_1,c_char *param_2,int param_3,undefined4 param_4)

{
  usize uVar1;
  double *pdVar2;
  double local_38;
  
  if (param_2 != (c_char *)0x0) {
    uVar1 = strlen(param_2);
    sqlite3AtoF(param_2,&local_38,(uint)uVar1 & 0x3fffffff,1);
    if (param_3 != 0) {
      local_38 = -local_38;
    }
    pdVar2 = (double *)sqlite3DbMallocRawNN(*param_1,8);
    if (pdVar2 != (double *)0x0) {
      *pdVar2 = local_38;
    }
    sqlite3VdbeAddOp4(param_1,0x98,0,param_4,0,pdVar2,0xfffffff3);
  }
  return;
}

