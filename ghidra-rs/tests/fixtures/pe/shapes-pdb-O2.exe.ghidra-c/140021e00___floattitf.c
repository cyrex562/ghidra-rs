
float16 * __cdecl __floattitf(float16 *__return_storage_ptr__,ulong128 *param_1)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong lVar3;
  longlong lVar4;
  ulonglong uVar5;
  float16 *pfVar6;
  ulonglong uVar7;
  byte bVar8;
  
  uVar1 = *(ulonglong *)__return_storage_ptr__;
  uVar2 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  if (uVar1 == 0 && uVar2 == 0) {
    return (float16 *)0x0;
  }
  uVar5 = (longlong)uVar2 >> 0x3f;
  uVar7 = (uVar1 ^ uVar5) - uVar5;
  uVar5 = ((uVar2 ^ uVar5) - uVar5) - (ulonglong)((uVar1 ^ uVar5) < uVar5);
  pfVar6 = (float16 *)(uVar2 & 0x8000000000000000);
  lVar3 = 0x3f;
  if (uVar5 != 0) {
    for (; uVar5 >> lVar3 == 0; lVar3 = lVar3 + -1) {
    }
  }
  lVar4 = 0x3f;
  if (uVar7 != 0) {
    for (; uVar7 >> lVar4 == 0; lVar4 = lVar4 + -1) {
    }
  }
  bVar8 = (byte)lVar4 ^ 0x3f | 0x40;
  if (uVar5 != 0) {
    bVar8 = (byte)lVar3 ^ 0x3f;
  }
  if (0x70 < (bVar8 ^ 0x7f)) {
    for (; (uVar2 & 1) == 0; uVar2 = uVar2 >> 1 | 0x8000000000000000) {
    }
    lVar3 = 0;
    if (uVar1 != 0) {
      for (; (uVar1 >> lVar3 & 1) == 0; lVar3 = lVar3 + 1) {
      }
    }
  }
  return pfVar6;
}

