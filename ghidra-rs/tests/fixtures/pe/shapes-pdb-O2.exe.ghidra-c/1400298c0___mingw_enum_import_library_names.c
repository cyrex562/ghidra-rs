
/* WARNING: Removing unreachable block (ram,0x00014002994d) */

char * __cdecl __mingw_enum_import_library_names(int param_1)

{
  uint *puVar1;
  dword *pdVar2;
  uint *puVar3;
  longlong lVar4;
  
  lVar4 = 0;
  while ((0x33658 < *(uint *)(IMAGE_SECTION_HEADER_140000180.Name + lVar4 + 0xc) ||
         (*(uint *)(IMAGE_SECTION_HEADER_140000180.Name + lVar4 + 0xc) +
          *(int *)(IMAGE_SECTION_HEADER_140000180.Name + lVar4 + 8) < 0x33659))) {
    lVar4 = lVar4 + 0x28;
    if ((int)lVar4 == 0x118) {
      return (char *)0x0;
    }
  }
  pdVar2 = &DWORD_140033664;
  do {
    puVar3 = pdVar2;
    if (*pdVar2 == 0) {
      return (char *)0x0;
    }
    do {
      if (param_1 < 1) {
        return IMAGE_DOS_HEADER_140000000.e_magic + *puVar3;
      }
      param_1 = param_1 + -1;
      pdVar2 = puVar3 + 5;
      puVar1 = puVar3 + 3;
      puVar3 = pdVar2;
    } while (*puVar1 != 0);
  } while( true );
}

