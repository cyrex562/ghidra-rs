
____0_i32 wcsrchr(i32 *str,i32 value)

{
  int iVar1;
  longlong lVar2;
  ____0_i32 piVar3;
  ulonglong uVar4;
  ulonglong uVar5;
  longlong lVar6;
  
                    /* Unresolved local var: i32 sentinel@[???]
                       Unresolved local var: usize i@[???] */
  lVar2 = ZEXT48(str) - 4;
  uVar5 = 0;
  do {
    uVar4 = uVar5;
    lVar2 = lVar2 + 4;
    uVar5 = uVar4 + 1;
  } while (*(int *)lVar2 != 0);
                    /* Unresolved local var: usize i@[???] */
  lVar2 = uVar4 + 2;
  lVar6 = (uVar4 & 0x3fffffff) * 4 + ZEXT48(str) + 4;
  piVar3 = (____0_i32)0x0;
  do {
    uVar4 = uVar5;
    lVar2 = lVar2 + -1;
    if (lVar2 == 0) {
      uVar5 = 0;
      if ((uVar4 & 0xffffffff) == 0) {
        return (____0_i32)0x0;
      }
      goto LAB_000346c8;
    }
    iVar1 = (int)lVar6;
    lVar6 = lVar6 + -4;
    uVar5 = uVar4 - 1;
  } while (*(int *)(iVar1 + -4) != value);
  if ((uVar4 & 0xffffffff) != 0) {
LAB_000346c8:
    piVar3 = (____0_i32)((int)str + (int)((uVar5 & 0xffffffff) << 2));
  }
  return piVar3;
}

