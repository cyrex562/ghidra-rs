
/* WARNING: Removing unreachable block (ram,0x0001400201cc) */

undefined1 __fixunssfei(uchar *param_1,ulong64 param_2,float param_3)

{
  byte *pbVar1;
  byte bVar2;
  uint uVar3;
  int iVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  uint uVar8;
  uchar *puVar9;
  undefined1 auVar10 [16];
  
  uVar3 = 1;
  if ((param_2 != 0) &&
     (uVar8 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar3 = uVar8 & 0x1ffff, (uVar8 & 0x1fff0) != 0)) {
    uVar3 = 0x10;
  }
  uVar8 = (uint)param_2 >> 3 & 0x1fff;
  if ((param_2 & 7) != 0) {
    uVar8 = uVar8 + 1;
  }
  uVar3 = (uVar8 + uVar3) - 1 & -uVar3;
  uVar8 = uVar3 >> 2 & 0x3fff;
  if (uVar8 < 2) {
    if (uVar8 == 0) goto LAB_140020238;
    if (uVar8 == 1) {
      *(int *)param_1 = (int)param_3;
      goto LAB_140020238;
    }
  }
  else {
    if (uVar8 == 4) {
      auVar10 = (undefined1  [16])__fixunssfti(param_3);
      *(int *)param_1 = auVar10._0_4_;
      *(int *)(param_1 + 0xc) = auVar10._12_4_;
      *(longlong *)(param_1 + 4) = auVar10._4_8_;
      param_1 = auVar10._0_8_;
      goto LAB_140020238;
    }
    if (uVar8 == 3) {
      auVar10 = (undefined1  [16])__fixunssfti(param_3);
      *(int *)param_1 = auVar10._0_4_;
      *(longlong *)(param_1 + 4) = auVar10._4_8_;
      param_1 = auVar10._0_8_;
      goto LAB_140020238;
    }
    if (uVar8 == 2) {
      *(longlong *)param_1 = (longlong)param_3;
      goto LAB_140020238;
    }
  }
  uVar5 = (ulonglong)uVar3 & 0xffff;
  uVar3 = (uint)param_3 >> 0x17 & 0xff;
  iVar4 = (int)uVar5;
  if (uVar3 - 1 < 0xfe) {
    uVar8 = uVar3;
    if (uVar3 < 0x97) {
      uVar8 = 0x96;
    }
    uVar8 = uVar8 + 0x7fffff6a & 0x7fffffff;
    if (uVar3 < 0x97) goto LAB_1400201ac;
    param_3 = (float)((uint)param_3 & 0x807fffff | 0x4b000000);
    uVar6 = (ulonglong)uVar8;
    if (iVar4 != 0) goto LAB_1400201b4;
LAB_1400201d8:
    puVar9 = (uchar *)0x1;
  }
  else {
    uVar8 = 0;
LAB_1400201ac:
    uVar6 = (ulonglong)uVar8;
    if (iVar4 == 0) goto LAB_1400201d8;
LAB_1400201b4:
    uVar7 = 0;
    do {
      puVar9 = param_1 + uVar7;
      puVar9[0] = '\0';
      puVar9[1] = '\0';
      puVar9[2] = '\0';
      puVar9[3] = '\0';
      uVar7 = uVar7 + 4;
      puVar9 = param_1;
    } while (uVar5 != uVar7);
  }
  pbVar1 = puVar9 + (uVar6 >> 3);
  uVar3 = (uint)uVar6 & 7;
  bVar2 = (byte)(-1 << (uVar6 & 7));
  if ((uVar6 & 7) != 0) {
    pbVar1[3] = pbVar1[3] & bVar2 | (byte)((uint)(int)param_3 >> (ulonglong)(0x18 - uVar3 & 0x1f));
  }
  iVar4 = (int)param_3 << (ulonglong)uVar3;
  *pbVar1 = *pbVar1 & (bVar2 ^ 0xff) | (byte)iVar4;
  pbVar1[1] = (byte)((uint)iVar4 >> 8);
  pbVar1[2] = (byte)((uint)iVar4 >> 0x10);
LAB_140020238:
  return (char)param_1;
}

