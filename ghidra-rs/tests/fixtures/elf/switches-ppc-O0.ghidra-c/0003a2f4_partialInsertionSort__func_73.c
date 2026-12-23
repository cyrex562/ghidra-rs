
bool partialInsertionSort__func_73(usize a,usize b,c_stdlib_qsort_r_Context *context)

{
  u8 uVar1;
  usize uVar2;
  _func_c_int_anyopaque_ptr_anyopaque_ptr__ptranyopaque *p_Var3;
  __anyopaque paVar4;
  int iVar5;
  c_int cVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  u8 *puVar10;
  u8 *puVar11;
  int iVar12;
  uint uVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  u8 *puVar18;
  byte bVar19;
  usize uVar20;
  
                    /* Unresolved local var: usize i@[???] */
  uVar15 = a + 1;
  puVar18 = context->base;
  uVar2 = context->size;
  p_Var3 = context->compare;
  paVar4 = context->arg;
  if (b - a < 0x32) {
    if (a + 1 < b) {
      iVar17 = ~a + b;
      puVar11 = puVar18 + uVar2 * uVar15;
      puVar18 = puVar18 + uVar2 * a;
      do {
        cVar6 = (*p_Var3)(puVar11,puVar18,paVar4);
        if (cVar6 < 0) goto LAB_0003a3d8;
        iVar17 = iVar17 + -1;
        uVar15 = uVar15 + 1;
        puVar11 = puVar11 + uVar2;
        puVar18 = puVar18 + uVar2;
      } while (iVar17 != 0);
      uVar15 = b;
    }
LAB_0003a3d8:
    bVar9 = uVar15 == b;
  }
  else {
    iVar17 = 0;
    bVar19 = (uVar2 == 0) << 1;
    do {
      if (uVar15 < b) {
        puVar10 = puVar18 + uVar2 * uVar15;
        iVar14 = b - uVar15;
        puVar11 = puVar18 + uVar2 * (uVar15 - 1);
        while (cVar6 = (*p_Var3)(puVar10,puVar11,paVar4), -1 < cVar6) {
          iVar14 = iVar14 + -1;
          uVar15 = uVar15 + 1;
          puVar11 = puVar11 + uVar2;
          puVar10 = puVar10 + uVar2;
          if (iVar14 == 0) {
            return true;
          }
        }
      }
      if (b == uVar15) {
        goto LAB_0003a3d8;
      }
      uVar16 = uVar15 - 1;
      if ((bool)(bVar19 >> 1 & 1)) {
        if ((1 < uVar15 - a) && (a < uVar16)) {
          uVar16 = uVar15 - 2;
          do {
            cVar6 = (*p_Var3)(puVar18,puVar18,paVar4);
            if (-1 < cVar6) break;
            bVar9 = a < uVar16;
            uVar16 = uVar16 - 1;
          } while (bVar9);
        }
      }
      else {
        iVar14 = uVar16 * uVar2;
        puVar10 = puVar18 + uVar15 * uVar2 + -1;
        puVar11 = puVar18 + iVar14 + -1;
        uVar20 = uVar2;
        do {
          puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
          puVar10 = puVar10 + 1;
          uVar1 = *puVar10;
          *puVar10 = *puVar11;
          *puVar11 = uVar1;
          uVar20 = uVar20 - 1;
        } while (uVar20 != 0);
        if ((1 < uVar15 - a) && (a < uVar16)) {
                    /* Unresolved local var: usize j@[???] */
          iVar12 = 0;
          do {
            iVar5 = uVar16 * uVar2;
            uVar16 = uVar16 - 1;
            cVar6 = (*p_Var3)(puVar18 + iVar5,puVar18 + uVar16 * uVar2,paVar4);
            if (-1 < cVar6) break;
            puVar11 = puVar18 + uVar2 * (uVar15 - 2) + -1 + -uVar2 * iVar12;
            puVar10 = puVar18 + iVar14 + -1 + -uVar2 * iVar12;
            uVar20 = uVar2;
            do {
              puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar10 = puVar10 + 1;
              uVar1 = *puVar10;
              *puVar10 = *puVar11;
              *puVar11 = uVar1;
              uVar20 = uVar20 - 1;
            } while (uVar20 != 0);
            iVar12 = iVar12 + 1;
          } while (a < uVar16);
        }
      }
      if ((1 < b - uVar15) && (uVar16 = uVar15 + 1, uVar16 < b)) {
                    /* Unresolved local var: usize j@[???] */
        iVar14 = 0;
        uVar13 = uVar15;
        uVar8 = uVar16;
        do {
          cVar6 = (*p_Var3)(puVar18 + uVar8 * uVar2,puVar18 + uVar13 * uVar2,paVar4);
          if (-1 < cVar6) break;
          if (!(bool)(bVar19 >> 1 & 1)) {
            puVar11 = puVar18 + uVar15 * uVar2 + -1 + uVar2 * iVar14;
            puVar10 = puVar18 + uVar2 * uVar16 + -1 + uVar2 * iVar14;
            uVar20 = uVar2;
            do {
              puVar11 = puVar11 + 1;
                    /* Unresolved local var: u8 tmp@[???] */
              puVar10 = puVar10 + 1;
              uVar1 = *puVar10;
              *puVar10 = *puVar11;
              *puVar11 = uVar1;
              uVar20 = uVar20 - 1;
            } while (uVar20 != 0);
          }
          uVar7 = uVar8 + 1;
          iVar14 = iVar14 + 1;
          uVar13 = uVar8;
          uVar8 = uVar7;
        } while (uVar7 != b);
      }
      iVar17 = iVar17 + 1;
    } while (iVar17 != 5);
    bVar9 = false;
  }
  return bVar9;
}

