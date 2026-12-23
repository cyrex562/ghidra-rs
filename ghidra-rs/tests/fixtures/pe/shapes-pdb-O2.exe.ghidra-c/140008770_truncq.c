
float16 * __cdecl truncq(float16 *__return_storage_ptr__,float16 *param_1)

{
  uint uVar1;
  ulonglong uVar2;
  float16 *pfVar3;
  uint uVar4;
  ulonglong uVar5;
  ulonglong uVar6;
  float16 *in_R8;
  ulonglong local_78;
  ulonglong uStack_70;
  undefined8 local_68;
  undefined8 uStack_60;
  ulonglong local_58;
  ulonglong uStack_50;
  float16 local_38;
  
  local_78 = *(ulonglong *)__return_storage_ptr__;
  uStack_70 = *(ulonglong *)((longlong)__return_storage_ptr__ + 8);
  uVar1 = (ushort)(uStack_70 >> 0x30) & 0x7fff;
  pfVar3 = (float16 *)(ulonglong)uVar1;
  if (uVar1 < 0x406f) {
    uVar4 = 1;
    if (0x3ffe < uVar1) {
      uVar4 = uVar1 + 0x11 & 0xff;
    }
    uVar6 = 0xffffffffffffffff;
    uVar2 = 0xffffffffffffffff >> ((byte)uVar4 & 0x3f);
    if ((uVar4 & 0x40) == 0) {
      uVar5 = uVar2;
    }
    else {
      uVar5 = 0;
      uVar6 = uVar2;
    }
    pfVar3 = (float16 *)(uVar5 & uStack_70);
    if ((uVar6 & local_78) != 0 || pfVar3 != (float16 *)0x0) {
      local_68 = 0;
      uStack_60 = 0x4077000000000000;
      local_58 = local_78;
      uStack_50 = uStack_70;
      __addtf3((float16 *)&local_78,(float16 *)&local_68,in_R8);
      pfVar3 = &local_38;
    }
  }
  return pfVar3;
}

