
ulong64 __cdecl strlen(schar *param_1)

{
  longlong lVar1;
  ulong64 uVar2;
  
  uVar2 = 0xffffffffffffffff;
  do {
    lVar1 = uVar2 + 1;
    uVar2 = uVar2 + 1;
  } while (param_1[lVar1] != '\0');
  return uVar2;
}

