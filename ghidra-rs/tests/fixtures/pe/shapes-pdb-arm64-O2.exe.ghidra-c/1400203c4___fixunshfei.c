
/* WARNING: Removing unreachable block (ram,0x00014002054c) */

undefined1 __fixunshfei(uchar *param_1,ulong64 param_2,float2 param_3)

{
  uchar *puVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  uint uVar6;
  ulonglong uVar7;
  uint uVar8;
  byte *pbVar9;
  undefined1 auVar10 [16];
  
  uVar3 = 1;
  if ((param_2 != 0) &&
     (uVar6 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar3 = uVar6 & 0x1ffff, (uVar6 & 0x1fff0) != 0)) {
    uVar3 = 0x10;
  }
  uVar6 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar6 = uVar6 + 1;
  }
  uVar3 = (uVar6 + uVar3) - 1 & -uVar3;
  uVar6 = uVar3 >> 2 & 0x3fff;
  if (uVar6 < 2) {
    if (uVar6 == 0) goto LAB_1400205f4;
    if (uVar6 == 1) {
      *(int *)param_1 = (int)param_3;
      goto LAB_1400205f4;
    }
  }
  else {
    if (uVar6 == 4) {
      auVar10 = (undefined1  [16])__fixunshfti(param_3);
      *(int *)param_1 = auVar10._0_4_;
      *(int *)(param_1 + 0xc) = auVar10._12_4_;
      *(longlong *)(param_1 + 4) = auVar10._4_8_;
      param_1 = auVar10._0_8_;
      goto LAB_1400205f4;
    }
    if (uVar6 == 3) {
      auVar10 = (undefined1  [16])__fixunshfti(param_3);
      *(int *)param_1 = auVar10._0_4_;
      *(longlong *)(param_1 + 4) = auVar10._4_8_;
      param_1 = auVar10._0_8_;
      goto LAB_1400205f4;
    }
    if (uVar6 == 2) {
      *(longlong *)param_1 = (longlong)param_3;
      goto LAB_1400205f4;
    }
  }
  uVar6 = (ushort)param_3 >> 10 & 0x1f;
  uVar5 = (ulonglong)uVar3 & 0xffff;
  iVar4 = (int)uVar5;
  if (uVar6 - 1 < 0x1e) {
    uVar3 = uVar6;
    if (uVar6 < 0x1a) {
      uVar3 = 0x19;
    }
    uVar3 = uVar3 + 0xffe7;
    if (uVar6 < 0x1a) goto LAB_140020528;
    uVar6 = (uint)(float2)((ushort)param_3 & 0x83ff | 0x6400);
    if (iVar4 != 0) goto LAB_140020534;
LAB_14002055c:
    pbVar9 = (byte *)0x1;
  }
  else {
    uVar3 = 0;
LAB_140020528:
    uVar6 = (uint)param_3;
    if (iVar4 == 0) goto LAB_14002055c;
LAB_140020534:
    uVar7 = 0;
    do {
      puVar1 = param_1 + uVar7;
      puVar1[0] = '\0';
      puVar1[1] = '\0';
      puVar1[2] = '\0';
      puVar1[3] = '\0';
      uVar7 = uVar7 + 4;
      pbVar9 = param_1;
    } while (uVar5 != uVar7);
  }
  iVar4 = uVar6 << (ulonglong)(uVar3 & 0xf);
  bVar2 = (byte)((uint)iVar4 >> 8);
  if ((uVar3 & 7) < 6) {
    if ((uVar3 & 7) != 5) {
      bVar2 = pbVar9[1] & (byte)(-2 << (ulonglong)(uVar3 + 2 & 7)) | bVar2;
    }
  }
  else {
    uVar8 = uVar3 + 3 & 7;
    pbVar9[2] = (pbVar9[2] >> (ulonglong)uVar8) << (ulonglong)uVar8 |
                (byte)(uVar6 >> (ulonglong)(0xb - (uVar3 + 3 & 7) & 0x1f));
  }
  *pbVar9 = (byte)iVar4 | *pbVar9 & ((byte)(-1 << (ulonglong)(uVar3 & 0x1f)) ^ 0xff);
  pbVar9[1] = bVar2;
LAB_1400205f4:
  return (char)param_1;
}

