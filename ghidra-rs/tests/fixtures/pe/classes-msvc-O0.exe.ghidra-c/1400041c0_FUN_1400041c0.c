
__uint64 FUN_1400041c0(longlong *param_1,ulonglong param_2)

{
  ulonglong uVar1;
  __uint64 _Var2;
  
  uVar1 = FUN_140004a10(param_1);
  _Var2 = FUN_140004c30(param_1);
  if (_Var2 - uVar1 / 2 < uVar1) {
  }
  else {
    _Var2 = uVar1 + uVar1 / 2;
    if (_Var2 < param_2) {
      _Var2 = param_2;
    }
  }
  return _Var2;
}

