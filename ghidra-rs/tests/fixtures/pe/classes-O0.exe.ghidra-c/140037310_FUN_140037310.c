
longlong FUN_140037310(undefined8 param_1,undefined8 param_2)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  
  uVar2 = (uint)param_1 & 0xffff;
  uVar1 = (uint)param_2;
  uVar5 = (uVar1 & 0xffff) * uVar2;
  uVar3 = (uint)((ulonglong)param_1 >> 0x10) & 0xffff;
  uVar4 = (uVar1 & 0xffff) * uVar3 + (uVar5 >> 0x10);
  uVar2 = uVar2 * (uVar1 >> 0x10) + (uVar4 & 0xffff);
  return CONCAT44((int)((ulonglong)param_2 >> 0x20) * (uint)param_1 +
                  (int)((ulonglong)param_1 >> 0x20) * uVar1,uVar2 * 0x10000 | uVar5 & 0xffff) +
         ((ulonglong)((uVar1 >> 0x10) * uVar3 + (uVar4 >> 0x10) + (uVar2 >> 0x10)) << 0x20);
}

