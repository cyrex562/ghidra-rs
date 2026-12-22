
/* WARNING: Removing unreachable block (ram,0x0027dcd0) */
/* WARNING: Removing unreachable block (ram,0x0027dd3c) */

longlong __ashrsi3(ulonglong param_1,int param_2)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  byte bVar4;
  ulonglong uVar5;
  
  uVar3 = (uint)param_1;
  uVar5 = (param_1 & 0xffffffff) >> 0x10;
  bVar4 = (byte)param_2;
  if (param_2 < 0x10) {
    if (param_2 == 0) goto LAB_0027dd38;
    iVar1 = ((int)(uVar5 << 0x10) >> 0x10) >> (bVar4 & 0x1f);
    uVar3 = (uint)(uVar5 << (-bVar4 & 0xf)) | (uint)((param_1 & 0xffff) >> (bVar4 & 0x1f));
  }
  else {
    iVar2 = (int)(uVar5 << 0x10);
    iVar1 = iVar2 >> 0x1f;
    uVar3 = (iVar2 >> 0x10) >> (bVar4 & 0xf);
  }
  uVar3 = iVar1 << 0x10 | uVar3 & 0xffff;
LAB_0027dd38:
  return (longlong)(int)uVar3;
}

