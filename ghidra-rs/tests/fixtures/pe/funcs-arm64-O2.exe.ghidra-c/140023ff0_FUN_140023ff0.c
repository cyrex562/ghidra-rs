
IMAGE_SECTION_HEADER * FUN_140023ff0(char *param_1)

{
  int iVar1;
  ulonglong uVar2;
  IMAGE_SECTION_HEADER *_Str1;
  int iVar3;
  
  uVar2 = FUN_140001f34((longlong)param_1);
  if (uVar2 < 9) {
    iVar3 = 7;
    _Str1 = &IMAGE_SECTION_HEADER_140000180;
    do {
      iVar1 = strncmp(_Str1->Name,param_1,8);
      if (iVar1 == 0) {
        return _Str1;
      }
      iVar3 = iVar3 + -1;
      _Str1 = _Str1 + 1;
    } while (iVar3 != 0);
  }
  return (IMAGE_SECTION_HEADER *)0x0;
}

