
void FUN_1400017c0(int param_1)

{
  code *pcVar1;
  int iVar2;
  undefined1 local_38 [40];
  
  iVar2 = __intrinsic_setjmp(&DAT_140038070,local_38);
  if (iVar2 == 0) {
    FUN_140001790(param_1);
    pcVar1 = (code *)swi(3);
    (*pcVar1)();
    return;
  }
  return;
}

