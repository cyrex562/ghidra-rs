
void FUN_1400074b0(longlong param_1,longlong param_2,longlong param_3,longlong param_4,int param_5,
                  char param_6)

{
  longlong lVar1;
  int iVar2;
  char *_Str1;
  char *_Str2;
  
  lVar1 = *(longlong *)(param_2 + 0x10);
  if (param_6 == '\0') {
    _Str1 = *(char **)(param_1 + 8);
    _Str2 = *(char **)(lVar1 + 8);
    if (_Str1 != _Str2) goto LAB_1400074f7;
  }
  else if (param_1 != lVar1) {
    _Str1 = *(char **)(param_1 + 8);
    _Str2 = *(char **)(lVar1 + 8);
LAB_1400074f7:
    iVar2 = strcmp(_Str1,_Str2);
    if (iVar2 != 0) {
                    /* WARNING: Could not recover jumptable at 0x000140007520. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      (**(code **)(**(longlong **)(param_1 + 0x10) + 0x28))
                (*(longlong **)(param_1 + 0x10),param_2,param_3,param_4);
      return;
    }
  }
  *(undefined1 *)(param_2 + 0x4d) = 1;
  if (param_4 != *(longlong *)(param_2 + 8)) {
    return;
  }
  *(undefined1 *)(param_2 + 0x4c) = 1;
  if (*(longlong *)(param_2 + 0x20) == 0) {
    *(longlong *)(param_2 + 0x20) = param_3;
    *(int *)(param_2 + 0x30) = param_5;
    *(undefined4 *)(param_2 + 0x3c) = 1;
    iVar2 = param_5;
  }
  else {
    if (*(longlong *)(param_2 + 0x20) != param_3) {
      *(int *)(param_2 + 0x3c) = *(int *)(param_2 + 0x3c) + 1;
      goto LAB_140007576;
    }
    iVar2 = *(int *)(param_2 + 0x30);
    if (*(int *)(param_2 + 0x30) == 2) {
      *(int *)(param_2 + 0x30) = param_5;
      iVar2 = param_5;
    }
  }
  if (iVar2 != 1) {
    return;
  }
  if (*(int *)(param_2 + 0x48) != 1) {
    return;
  }
LAB_140007576:
  *(undefined1 *)(param_2 + 0x4e) = 1;
  return;
}

