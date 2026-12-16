
/* WARNING: Unknown calling convention */

f32 roundf(f32 x)

{
  undefined1 *puVar1;
  uint uVar2;
  undefined4 in_f1;
  undefined1 local_c [12];
  
                    /* Unresolved local var: f32 x@[???]
                       Unresolved local var: f32 f32_toint@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: u32 e@[???]
                       Unresolved local var: f32 y@[???] */
  puVar1 = (undefined1 *)(float)(double)CONCAT44(x,in_f1);
  uVar2 = (uint)puVar1 >> 0x17 & 0xff;
  if (uVar2 < 0x96) {
    if (uVar2 < 0x7e) {
      puVar1 = local_c;
    }
    else if ((int)puVar1 < 0) {
      return (f32)puVar1;
    }
  }
  return (f32)puVar1;
}

