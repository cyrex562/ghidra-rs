
void FUN_1400047d0(longlong param_1,longlong *param_2,longlong param_3,int param_4,char param_5)

{
  longlong lVar1;
  int iVar2;
  char *_Str2;
  char *_Str1;
  
  lVar1 = param_2[2];
  if (param_5 == '\0') {
    _Str1 = *(char **)(param_1 + 8);
    if ((_Str1 == *(char **)(lVar1 + 8)) ||
       (iVar2 = strcmp(_Str1,*(char **)(lVar1 + 8)), iVar2 == 0)) goto LAB_140004883;
    _Str2 = *(char **)(*param_2 + 8);
    if (_Str1 == _Str2) goto LAB_140004853;
  }
  else {
    if (param_1 == lVar1) {
LAB_140004883:
      if ((param_3 == param_2[1]) && (*(int *)((longlong)param_2 + 0x34) != 1)) {
        *(int *)((longlong)param_2 + 0x34) = param_4;
      }
      return;
    }
    _Str1 = *(char **)(param_1 + 8);
    iVar2 = strcmp(_Str1,*(char **)(lVar1 + 8));
    if (iVar2 == 0) goto LAB_140004883;
    if (param_1 == *param_2) goto LAB_140004853;
    _Str2 = *(char **)(*param_2 + 8);
  }
  iVar2 = strcmp(_Str1,_Str2);
  if (iVar2 != 0) {
    return;
  }
LAB_140004853:
  if ((param_3 == param_2[4]) || (param_3 == param_2[5])) {
    if (param_4 == 1) {
      *(undefined4 *)(param_2 + 7) = 1;
      return;
    }
    return;
  }
  *(int *)(param_2 + 7) = param_4;
  param_2[5] = param_3;
  *(int *)(param_2 + 8) = (int)param_2[8] + 1;
  if ((*(int *)((longlong)param_2 + 0x3c) == 1) && ((int)param_2[6] == 2)) {
    *(undefined1 *)((longlong)param_2 + 0x4e) = 1;
  }
  *(undefined4 *)((longlong)param_2 + 0x44) = 4;
  return;
}

