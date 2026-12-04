
bool FUN_140006580(longlong *param_1,longlong *param_2)

{
  int iVar1;
  longlong lVar2;
  char *_Str1;
  char *_Str2;
  
  if ((*(byte *)(param_1 + 2) & 0x18) == 0) {
    if ((param_2 == (longlong *)0x0) ||
       (lVar2 = FUN_140005f70(param_2,&PTR_PTR_140058be8,(longlong *)&PTR_PTR_140058c88,0),
       lVar2 == 0)) {
      return false;
    }
    if ((*(byte *)(lVar2 + 0x10) & 0x18) == 0) {
      _Str1 = (char *)param_1[1];
      _Str2 = (char *)param_2[1];
      if (_Str1 == _Str2) {
        return true;
      }
      goto LAB_14000659f;
    }
  }
  if (param_1 == param_2) {
    return true;
  }
  _Str1 = (char *)param_1[1];
  _Str2 = (char *)param_2[1];
LAB_14000659f:
  iVar1 = strcmp(_Str1,_Str2);
  return iVar1 == 0;
}

