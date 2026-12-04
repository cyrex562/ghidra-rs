
uint FUN_140029830(longlong param_1)

{
  longlong lVar1;
  
  lVar1 = 0;
  while ((param_1 - 0x140000000U <
          (ulonglong)*(uint *)(IMAGE_SECTION_HEADER_140000180.Name + lVar1 + 0xc) ||
         ((ulonglong)
          (*(uint *)(IMAGE_SECTION_HEADER_140000180.Name + lVar1 + 0xc) +
          *(int *)(IMAGE_SECTION_HEADER_140000180.Name + lVar1 + 8)) <= param_1 - 0x140000000U))) {
    lVar1 = lVar1 + 0x28;
    if ((int)lVar1 == 0x118) {
      return 0;
    }
  }
  return ~*(uint *)(IMAGE_SECTION_HEADER_140000180.Name + lVar1 + 0x24) >> 0x1f;
}

