
u8 * __strcpy_chk(u8 *dest,u8 *src,usize dest_n)

{
  undefined8 in_r0;
  usize uVar1;
  undefined4 in_register_00000028;
  u8 *puVar2;
  u8 *puVar3;
  longlong lVar4;
  
                    /* Unresolved local var: usize i@[???] */
  lVar4 = CONCAT44(in_register_00000028,dest_n);
  if (dest_n == 0) goto LAB_00044148;
  puVar2 = src + -1;
  puVar3 = dest + -1;
  uVar1 = 0;
  do {
    puVar2 = puVar2 + 1;
    if (*puVar2 == 0) goto LAB_0004414c;
    puVar3[1] = *puVar2;
    puVar3 = puVar3 + 1;
    uVar1 = uVar1 + 1;
    lVar4 = lVar4 + -1;
  } while (lVar4 != 0);
  do {
    trapWord(0x1f,in_r0,in_r0);
LAB_00044148:
    uVar1 = 0;
LAB_0004414c:
  } while (uVar1 == dest_n);
  dest[uVar1] = 0;
  return dest;
}

