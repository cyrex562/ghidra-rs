
char * __cdecl __mingw_enum_import_library_names(int param_1)

{
  dword *pdVar1;
  uint *puVar2;
  dword *pdVar3;
  dword *pdVar4;
  int iVar5;
  
  iVar5 = 7;
  puVar2 = &IMAGE_SECTION_HEADER_00400170.VirtualAddress;
  while ((0x3f6e0 < *puVar2 || (*puVar2 + puVar2[-1] < 0x3f6e1))) {
    puVar2 = puVar2 + 10;
    iVar5 = iVar5 + -1;
    if (iVar5 == 0) {
      return (char *)0x0;
    }
  }
  pdVar3 = &DWORD_0043f6ec;
  do {
    pdVar4 = pdVar3;
    if (*pdVar3 == 0) {
      return (char *)0x0;
    }
    do {
      if (param_1 < 1) {
        return IMAGE_DOS_HEADER_00400000.e_magic + *pdVar4;
      }
      param_1 = param_1 + -1;
      pdVar3 = pdVar4 + 5;
      pdVar1 = pdVar4 + 3;
      pdVar4 = pdVar3;
    } while (*pdVar1 != 0);
  } while( true );
}

