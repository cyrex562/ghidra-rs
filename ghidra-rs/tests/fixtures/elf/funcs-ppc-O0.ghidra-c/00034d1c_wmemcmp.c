
/* WARNING: Removing unreachable block (ram,0x00034d74) */

c_int wmemcmp(i32 *a,i32 *b,usize len)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  undefined4 in_register_00000028;
  int *piVar4;
  longlong lVar5;
  
  lVar5 = CONCAT44(in_register_00000028,len);
  if ((a != b) && (len != 0)) {
                    /* Unresolved local var: i32 rhs_elem@[???]
                       Unresolved local var: i32 lhs_elem@[???] */
    piVar4 = a + -1;
    piVar3 = b + -1;
    do {
      piVar3 = piVar3 + 1;
      iVar1 = *piVar3;
      piVar4 = piVar4 + 1;
      iVar2 = *piVar4;
      if ((iVar2 != iVar1) && (iVar2 < iVar1 != true)) {
        if (iVar2 < iVar1) {
          return -1;
        }
        return 1;
      }
      lVar5 = lVar5 + -1;
    } while (lVar5 != 0);
  }
  return 0;
}

