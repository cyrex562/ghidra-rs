
int __thiscall FUN_00401a70(void *this,int param_1)

{
  int iVar1;
  
  iVar1 = setjmp3(&DAT_00405178,0,this);
  if (iVar1 == 0) {
    FUN_00401a40(param_1);
    iVar1 = -1;
  }
  return iVar1;
}

