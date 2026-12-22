
/* WARNING: Removing unreachable block (ram,0x0027dc6c) */
/* WARNING: Removing unreachable block (ram,0x0027dcc8) */

longlong __lshrsi3(ulonglong param_1,int param_2)

{
  uint uVar1;
  byte bVar3;
  uint uVar2;
  ulonglong uVar4;
  
  uVar1 = (uint)param_1;
  uVar4 = (param_1 & 0xffffffff) >> 0x10;
  bVar3 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) goto LAB_0027dcc4;
    uVar2 = (uint)(uVar4 << (-bVar3 & 0xf)) | (uint)((param_1 & 0xffff) >> (bVar3 & 0x1f));
    uVar1 = (uint)((uVar4 >> (bVar3 & 0x1f)) << 0x10);
  }
  else {
    uVar1 = 0;
    uVar2 = (uint)(uVar4 >> (bVar3 & 0xf));
  }
  uVar1 = uVar1 | uVar2 & 0xffff;
LAB_0027dcc4:
  return (longlong)(int)uVar1;
}

