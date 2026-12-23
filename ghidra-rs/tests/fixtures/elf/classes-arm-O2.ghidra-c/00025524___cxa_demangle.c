
/* WARNING: Heritage AFTER dead removal. Example location: r0 : 0x000258d4 */
/* WARNING: Restarted to delay deadcode elimination for space: register */
/* WARNING: Exceeded maximum restarts with more pending */

char * __cxa_demangle(char *MangledName,char *Buf,size_t *N,intptr_t *Status)

{
  ushort uVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  usize uVar4;
  c_int cVar5;
  BlockMeta *pBVar6;
  BlockMeta *pBVar7;
  intptr_t iVar8;
  uint uVar9;
  size_t __size;
  int iVar10;
  ForwardTemplateReference **ppFVar11;
  int iVar12;
  Node **ppNVar13;
  Node **ppNVar14;
  Node **ppNVar15;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **ppPVar16;
  char *pcVar17;
  BlockMeta *pBVar18;
  bool bVar19;
  Node *local_11e8;
  char *local_11e4;
  uint local_11e0;
  size_t local_11dc;
  undefined4 local_11d8;
  undefined4 local_11d4;
  undefined4 local_11d0;
  undefined1 local_11cc;
  undefined1 local_11c8 [390];
  bool local_1042;
  size_t local_1040;
  uint local_103c;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *pPStack_1038;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *pPStack_1034;
  BlockMeta local_1030 [512];
  BlockMeta *local_30;
  
                    /* Unresolved local var: Demangler Parser@[DW_OP_breg13(sp): +64]
                       Unresolved local var: intptr_t InternalStatus@[???]
                       Unresolved local var: Node * AST@[???] */
  if ((MangledName == (char *)0x0) || ((Buf != (char *)0x0 && (N == (size_t *)0x0)))) {
    if (Status == (intptr_t *)0x0) {
      return (char *)0x0;
    }
    *Status = -3;
    return (char *)0x0;
  }
  uVar4 = strlen((c_char *)MangledName);
  local_11c8._24_4_ = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x4);
  local_11c8._28_4_ = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0x8);
  local_11c8._32_4_ = *(undefined4 *)((undefined1  [16])0x0 + (undefined1  [16])0xc);
  ppNVar13 = (Node **)(local_11c8 + 0x14);
  ppNVar14 = (Node **)(local_11c8 + 0xa0);
  ppFVar11 = (ForwardTemplateReference **)(local_11c8 + 0x174);
  local_11c8._20_4_ = (Node *)0x0;
                    /* Unresolved local var: Node * Ty@[???] */
  local_11c8._36_4_ = (Node *)0x0;
  local_11c8._52_4_ = (Node *)0x0;
  local_11c8._68_4_ = (Node *)0x0;
  local_11c8._84_4_ = (Node *)0x0;
  local_11c8._100_4_ = (Node *)0x0;
  local_11c8._116_4_ = (Node *)0x0;
  local_11c8._132_4_ = (Node *)0x0;
  local_11c8._16_4_ = local_11c8 + 0x94;
  local_11c8._160_4_ = (Node *)0x0;
  ppNVar15 = (Node **)(local_11c8 + 300);
  local_11c8._176_4_ = (Node *)0x0;
  local_11c8._192_4_ = (Node *)0x0;
  local_11c8._208_4_ = (Node *)0x0;
  local_11c8._224_4_ = (Node *)0x0;
  local_11c8._240_4_ = (Node *)0x0;
  local_11c8._256_4_ = (Node *)0x0;
  local_11c8._272_4_ = (Node *)0x0;
  local_11c8._156_4_ = local_11c8 + 0x120;
  local_11c8._296_4_ = local_11c8 + 0x14c;
  local_11c8._4_4_ = MangledName + uVar4;
  local_11c8._300_4_ = (Node *)0x0;
  local_11c8._316_4_ = (Node *)0x0;
  ppPVar16 = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)
             (local_11c8 + 0x158);
  local_11c8._372_4_ = (ForwardTemplateReference *)0x0;
  local_11c8._368_4_ = local_11c8 + 0x184;
  local_11c8[0x184] = true;
  local_11c8[0x185] = false;
  local_11c8._344_4_ = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)0x0;
  local_11c8._340_4_ = local_11c8 + 0x168;
  local_1040 = 0xffffffff;
  local_103c = 0;
  local_1042 = false;
  local_1030[0].Current = 0;
  local_11c8._0_4_ = MangledName;
  local_11c8._8_4_ = ppNVar13;
  local_11c8._12_4_ = ppNVar13;
  local_11c8._40_4_ = local_11c8._24_4_;
  local_11c8._44_4_ = local_11c8._28_4_;
  local_11c8._48_4_ = local_11c8._32_4_;
  local_11c8._56_4_ = local_11c8._24_4_;
  local_11c8._60_4_ = local_11c8._28_4_;
  local_11c8._64_4_ = local_11c8._32_4_;
  local_11c8._72_4_ = local_11c8._24_4_;
  local_11c8._76_4_ = local_11c8._28_4_;
  local_11c8._80_4_ = local_11c8._32_4_;
  local_11c8._88_4_ = local_11c8._24_4_;
  local_11c8._92_4_ = local_11c8._28_4_;
  local_11c8._96_4_ = local_11c8._32_4_;
  local_11c8._104_4_ = local_11c8._24_4_;
  local_11c8._108_4_ = local_11c8._28_4_;
  local_11c8._112_4_ = local_11c8._32_4_;
  local_11c8._120_4_ = local_11c8._24_4_;
  local_11c8._124_4_ = local_11c8._28_4_;
  local_11c8._128_4_ = local_11c8._32_4_;
  local_11c8._136_4_ = local_11c8._24_4_;
  local_11c8._140_4_ = local_11c8._28_4_;
  local_11c8._144_4_ = local_11c8._32_4_;
  local_11c8._148_4_ = ppNVar14;
  local_11c8._152_4_ = ppNVar14;
  local_11c8._164_4_ = local_11c8._24_4_;
  local_11c8._168_4_ = local_11c8._28_4_;
  local_11c8._172_4_ = local_11c8._32_4_;
  local_11c8._180_4_ = local_11c8._24_4_;
  local_11c8._184_4_ = local_11c8._28_4_;
  local_11c8._188_4_ = local_11c8._32_4_;
  local_11c8._196_4_ = local_11c8._24_4_;
  local_11c8._200_4_ = local_11c8._28_4_;
  local_11c8._204_4_ = local_11c8._32_4_;
  local_11c8._212_4_ = local_11c8._24_4_;
  local_11c8._216_4_ = local_11c8._28_4_;
  local_11c8._220_4_ = local_11c8._32_4_;
  local_11c8._228_4_ = local_11c8._24_4_;
  local_11c8._232_4_ = local_11c8._28_4_;
  local_11c8._236_4_ = local_11c8._32_4_;
  local_11c8._244_4_ = local_11c8._24_4_;
  local_11c8._248_4_ = local_11c8._28_4_;
  local_11c8._252_4_ = local_11c8._32_4_;
  local_11c8._260_4_ = local_11c8._24_4_;
  local_11c8._264_4_ = local_11c8._28_4_;
  local_11c8._268_4_ = local_11c8._32_4_;
  local_11c8._276_4_ = local_11c8._24_4_;
  local_11c8._280_4_ = local_11c8._28_4_;
  local_11c8._284_4_ = local_11c8._32_4_;
  local_11c8._288_4_ = ppNVar15;
  local_11c8._292_4_ = ppNVar15;
  local_11c8._304_4_ = local_11c8._24_4_;
  local_11c8._308_4_ = local_11c8._28_4_;
  local_11c8._312_4_ = local_11c8._32_4_;
  local_11c8._320_4_ = local_11c8._24_4_;
  local_11c8._324_4_ = local_11c8._28_4_;
  local_11c8._328_4_ = local_11c8._32_4_;
  local_11c8._332_4_ = ppPVar16;
  local_11c8._336_4_ = ppPVar16;
  local_11c8._348_4_ = local_11c8._24_4_;
  local_11c8._352_4_ = local_11c8._28_4_;
  local_11c8._356_4_ = local_11c8._32_4_;
  local_11c8._360_4_ = ppFVar11;
  local_11c8._364_4_ = ppFVar11;
  local_11c8._376_4_ = local_11c8._24_4_;
  local_11c8._380_4_ = local_11c8._28_4_;
  local_11c8._384_4_ = local_11c8._32_4_;
  pPStack_1038 = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)
                 local_11c8._24_4_;
  pPStack_1034 = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)
                 local_11c8._28_4_;
  local_1030[0].Next = (BlockMeta *)local_11c8._32_4_;
  local_30 = local_1030;
  if (uVar4 < 2) goto LAB_00025724;
                    /* Unresolved local var: size_type __rlen@[???] */
  if (*(short *)MangledName == 0x5a5f) {
    iVar12 = 2;
LAB_00025750:
    local_11c8._0_4_ = MangledName + iVar12;
                    /* Unresolved local var: Node * Encoding@[???] */
    pBVar6 = (BlockMeta *)
             anon_unknown.dwarf_3519::itanium_demangle::
             AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
             ::parseEncoding((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)local_11c8,SUB41(MangledName,0));
    pBVar18 = local_30;
    uVar2 = local_11c8._0_4_;
    iVar8 = -2;
    pcVar17 = (char *)0x0;
    if (pBVar6 == (BlockMeta *)0x0) goto LAB_00025964;
    iVar12 = local_11c8._4_4_ - local_11c8._0_4_;
    pBVar7 = pBVar6;
    if (iVar12 != 0) {
      if (*(char *)(BlockMeta **)local_11c8._0_4_ != '.') goto LAB_00025964;
      iVar10 = local_30->Current;
      if (iVar10 - 0xfd8U < 0xfffff008) {
                    /* Unresolved local var: char * NewMeta@[???] */
        pBVar7 = malloc(0x1000);
        if (pBVar7 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
          std::terminate();
        }
        iVar10 = 0;
        pBVar7->Next = pBVar18;
        pBVar7->Current = 0;
        local_30 = pBVar7;
      }
      local_30->Current = iVar10 + 0x20;
      pBVar18 = (BlockMeta *)((int)&local_30[1].Next + iVar10);
      pBVar18->Next = (BlockMeta *)&PTR_hasRHSComponentSlow_000555dc;
      uVar1 = *(ushort *)((int)&local_30[1].Current + iVar10 + 1);
      *(undefined4 *)((int)&local_30[2].Current + iVar10) = uVar2;
      *(Kind *)((int)&local_30[1].Current + iVar10) = KDotSuffix;
      *(ushort *)((int)&local_30[1].Current + iVar10 + 1) = uVar1 & 0xf000 | 0x540;
      *(BlockMeta **)((int)&local_30[2].Next + iVar10) = pBVar6;
      *(int *)((int)&local_30[3].Next + iVar10) = iVar12;
      local_11c8._0_4_ = local_11c8._4_4_;
      pBVar6 = pBVar18;
    }
LAB_0002587c:
                    /* Unresolved local var: OutputBuffer O@[DW_OP_breg13(sp): +32] */
    local_11dc = 0;
    if (Buf != (char *)0x0) {
      local_11dc = *N;
    }
    local_11cc = 0;
    local_11d0 = 0;
    local_11d4 = 0xffffffff;
    local_11d8 = 0xffffffff;
    local_11e8 = (Node *)&PTR__OutputBuffer_0005434c;
    local_11e0 = 0;
    local_11e4 = Buf;
    (*(code *)pBVar6->Next[4].Next)(pBVar7,&local_11e8);
    if ((*(ushort *)((int)&pBVar6->Current + 1) & 0xc0) != 0x40) {
      (**(code **)&local_11e8[1].K)(&local_11e8,pBVar6);
    }
                    /* Unresolved local var: size_t Need@[???] */
    uVar9 = local_11e0 + 1;
    if (local_11dc < uVar9) {
      __size = local_11e0 + 0x3e1;
      if (__size < local_11dc << 1) {
        __size = local_11dc << 1;
      }
      local_11dc = __size;
      local_11e4 = realloc(local_11e4,__size);
      if (local_11e4 == (char *)0x0) {
                    /* WARNING: Subroutine does not return */
        abort();
      }
      uVar9 = local_11e0 + 1;
    }
    iVar8 = 0;
    local_11e4[local_11e0] = '\0';
    pcVar17 = local_11e4;
    local_11e0 = uVar9;
    if (N != (size_t *)0x0) {
      *N = uVar9;
    }
  }
  else {
    if (uVar4 == 2) goto LAB_00025724;
                    /* Unresolved local var: size_type __rlen@[???]
                       Unresolved local var: intptr_t __retval@[???] */
    iVar12 = 3;
    cVar5 = bcmp((u8 *)MangledName,(u8 *)0x129a0,3);
    if (cVar5 == 0) goto LAB_00025750;
    if (uVar4 < 4) {
LAB_00025724:
      pBVar6 = (BlockMeta *)
               anon_unknown.dwarf_3519::itanium_demangle::
               AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
               ::parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                            *)local_11c8);
      pBVar7 = pBVar6;
      if (local_11c8._4_4_ == local_11c8._0_4_) {
LAB_00025870:
        goto LAB_00025874;
      }
    }
    else {
                    /* Unresolved local var: size_type __rlen@[???] */
      if (*(int *)MangledName != 0x5a5f5f5f) {
        if (uVar4 != 4) {
                    /* Unresolved local var: size_type __rlen@[???]
                       Unresolved local var: intptr_t __retval@[???] */
          iVar12 = 5;
          cVar5 = bcmp((u8 *)MangledName,(u8 *)"____Z",5);
          if (cVar5 == 0) goto LAB_0002583c;
        }
        goto LAB_00025724;
      }
      iVar12 = 4;
LAB_0002583c:
      local_11c8._0_4_ = MangledName + iVar12;
                    /* Unresolved local var: Node * Encoding@[???]
                       Unresolved local var: bool RequireNumber@[???] */
      local_11e8 = anon_unknown.dwarf_3519::itanium_demangle::
                   AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   ::parseEncoding((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                                    *)local_11c8,SUB41(MangledName,0));
      uVar3 = local_11c8._4_4_;
      uVar2 = local_11c8._0_4_;
      pBVar6 = (BlockMeta *)0x0;
      pBVar7 = (BlockMeta *)0x0;
      if ((local_11e8 == (Node *)0x0) ||
         (pBVar7 = (BlockMeta *)(local_11c8._4_4_ - local_11c8._0_4_), pBVar7 < (BlockMeta *)0xd))
      goto LAB_00025870;
                    /* Unresolved local var: size_type __rlen@[???]
                       Unresolved local var: intptr_t __retval@[???] */
      pBVar7 = (BlockMeta *)bcmp((u8 *)local_11c8._0_4_,(u8 *)"_block_invoke",0xd);
      if (pBVar7 == (BlockMeta *)0x0) {
        local_11c8._0_4_ = (int)&((BlockMeta *)(uVar2 + 8))->Current + 1;
        bVar19 = false;
        if ((local_11c8._0_4_ != uVar3) &&
           (bVar19 = *(char *)&((BlockMeta *)local_11c8._0_4_)->Next == '_', bVar19)) {
          local_11c8._0_4_ = (int)&((BlockMeta *)(uVar2 + 8))->Current + 2;
        }
        pBVar7 = (BlockMeta *)local_11c8._0_4_;
                    /* Unresolved local var: char * Tmp@[DW_OP_reg0(r0)] */
        if ((uVar3 != local_11c8._0_4_) && (*(byte *)(BlockMeta **)local_11c8._0_4_ - 0x30 < 10)) {
          do {
            if (9 < *(byte *)(BlockMeta **)local_11c8._0_4_ - 0x30) {
              pBVar6 = (BlockMeta *)local_11c8._0_4_;
              goto LAB_00025ac0;
            }
            local_11c8._0_4_ = (int)(BlockMeta **)local_11c8._0_4_ + 1;
          } while (local_11c8._0_4_ != uVar3);
          pBVar6 = (BlockMeta *)uVar3;
LAB_00025ac0:
          bVar19 = (bool)(bVar19 & pBVar6 == pBVar7);
        }
        pBVar6 = (BlockMeta *)0x0;
        if (!bVar19) {
          pBVar6 = (BlockMeta *)0x0;
          if (uVar3 != local_11c8._0_4_) {
            if (*(char *)&((BlockMeta *)local_11c8._0_4_)->Next != '.') goto LAB_00025874;
            local_11c8._0_4_ = uVar3;
          }
          pBVar6 = (BlockMeta *)
                   anon_unknown.dwarf_3519::itanium_demangle::
                   AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                   ::
                   make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
                             ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                               *)local_11c8,(char (*) [34])"invocation function for block in ",
                              &local_11e8);
          pBVar7 = pBVar6;
        }
      }
LAB_00025874:
      if (pBVar6 != (BlockMeta *)0x0) goto LAB_0002587c;
    }
    iVar8 = -2;
    pcVar17 = (char *)0x0;
  }
LAB_00025964:
  if (Status != (intptr_t *)0x0) {
    *Status = iVar8;
  }
  while (pBVar6 = local_30, pBVar6 != (BlockMeta *)0x0) {
                    /* Unresolved local var: BlockMeta * Tmp@[DW_OP_reg0(r0)] */
    local_30 = pBVar6->Next;
    if (pBVar6 != local_1030) {
      free(pBVar6);
    }
  }
  local_1030[0].Current = 0;
  local_1030[0].Next = (BlockMeta *)0x0;
  local_30 = local_1030;
  if ((ForwardTemplateReference **)local_11c8._360_4_ != ppFVar11) {
    free((void *)local_11c8._360_4_);
  }
  if ((PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)local_11c8._332_4_ !=
      ppPVar16) {
    free((void *)local_11c8._332_4_);
  }
  if ((Node **)local_11c8._288_4_ != ppNVar15) {
    free((void *)local_11c8._288_4_);
  }
  if ((Node **)local_11c8._148_4_ != ppNVar14) {
    free((void *)local_11c8._148_4_);
  }
  if ((Node **)local_11c8._8_4_ != ppNVar13) {
    free((void *)local_11c8._8_4_);
  }
  return pcVar17;
}

