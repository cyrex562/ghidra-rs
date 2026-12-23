
float16 * __cdecl ldexp__func_50(float16 *__return_storage_ptr__,float16 *param_1,int param_2)

{
  longlong lVar1;
  longlong lVar2;
  char cVar3;
  byte bVar4;
  float16 *pfVar5;
  byte bVar6;
  int iVar7;
  ulonglong uVar8;
  uint uVar9;
  int iVar10;
  ulonglong uVar11;
  ulonglong uVar12;
  ulonglong local_d8;
  ulonglong uStack_d0;
  ulonglong local_c8;
  ulonglong uStack_c0;
  ushort uStack_aa;
  ulonglong local_a8;
  ulonglong uStack_a0;
  
  uVar11 = *(ulonglong *)__return_storage_ptr__;
  uVar12 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  local_d8 = uVar11;
  uStack_d0 = uVar12;
  local_c8 = uVar11;
  uStack_c0 = uVar12;
  local_a8 = uVar11;
  uStack_a0 = uVar12;
  pfVar5 = (float16 *)__unordtf2((float16 *)&local_d8,(float16 *)&local_c8);
  if ((int)pfVar5 == 0) {
    uStack_aa = (ushort)(uVar12 >> 0x30);
    pfVar5 = (float16 *)(ulonglong)(uStack_aa & 0x7fff);
    if ((uStack_aa & 0x7fff) < 0x7fff) {
      uVar9 = uStack_aa & 0x7fff;
      iVar10 = (int)param_1;
      if ((uVar12 & 0x7fff000000000000) == 0) {
        uVar8 = uVar12 << 1 | uVar11 >> 0x3f;
        lVar1 = 0x3f;
        if (uVar8 != 0) {
          for (; uVar8 >> lVar1 == 0; lVar1 = lVar1 + -1) {
          }
        }
        lVar2 = 0x3f;
        if (uVar11 * 2 != 0) {
          for (; uVar11 * 2 >> lVar2 == 0; lVar2 = lVar2 + -1) {
          }
        }
        uVar9 = ((uint)lVar2 ^ 0x3f) + 0x40;
        if (uVar8 != 0) {
          uVar9 = (uint)lVar1 ^ 0x3f;
        }
        uVar9 = 0xf - uVar9;
      }
      if (iVar10 < 0) {
        pfVar5 = (float16 *)(uVar12 & 0x8000000000000000);
        if ((iVar10 <= (int)-uVar9) && ((int)(-0x70 - uVar9) <= iVar10)) {
          iVar7 = 1 - (iVar10 + uVar9);
          if (-iVar10 < iVar7) {
            iVar7 = -iVar10;
          }
          cVar3 = '\0';
          for (uVar8 = uVar12; (uVar8 & 1) == 0; uVar8 = uVar8 >> 1 | 0x8000000000000000) {
            cVar3 = cVar3 + '\x01';
          }
          bVar4 = cVar3 + 0x40;
          lVar1 = 0;
          if (uVar11 != 0) {
            for (; (uVar11 >> lVar1 & 1) == 0; lVar1 = lVar1 + 1) {
            }
          }
          if (uVar11 != 0) {
            bVar4 = (byte)lVar1;
          }
          bVar6 = (char)iVar7 - 1;
          uVar12 = (ulonglong)(0 < (int)uVar9) << 0x30 | uVar12 & 0xffffffffffff;
          uVar11 = uVar11 >> (bVar6 & 0x3f) | uVar12 << 0x40 - (bVar6 & 0x3f);
          uVar12 = uVar12 >> (bVar6 & 0x3f);
          if ((bVar6 & 0x40) == 0) {
            uVar8 = uVar12;
          }
          else {
            uVar8 = 0;
            uVar11 = uVar12;
          }
          pfVar5 = (float16 *)
                   (~(ulonglong)(bVar4 == (bVar6 & 0x7f)) &
                   (uVar11 + 1 >> 1 | uVar8 + (0xfffffffffffffffe < uVar11) << 0x3f));
        }
      }
      else {
        pfVar5 = (float16 *)(uVar12 & 0x8000000000000000);
      }
    }
  }
  return pfVar5;
}

