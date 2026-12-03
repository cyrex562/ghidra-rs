
/* WARNING: Unknown calling convention */

f16 __trunch(f16 x)

{
  u16 uVar1;
  u32 uVar2;
  float fVar3;
  uint uVar4;
  uint uVar5;
  undefined2 in_register_00000302;
  
  fVar3 = (float)CONCAT22(in_register_00000302,x);
  uVar2 = __aeabi_h2f((u16)x);
                    /* Unresolved local var: u32 u@[???]
                       Unresolved local var: i32 e@[???]
                       Unresolved local var: u32 m@[???] */
  uVar5 = (uVar2 & 0x7fffffff) >> 0x17;
  if (uVar5 < 0x96) {
    uVar4 = uVar5 - 0x76;
    if (uVar5 < 0x7f) {
      uVar4 = 1;
    }
    if ((uVar2 & 0xffffffffU >> (uVar4 & 0xff)) != 0) {
      uVar1 = __aeabi_f2h(uVar2 & ~(0xffffffffU >> (uVar4 & 0xff)));
      fVar3 = (float)(uint)uVar1;
    }
  }
  return (f16)fVar3;
}

