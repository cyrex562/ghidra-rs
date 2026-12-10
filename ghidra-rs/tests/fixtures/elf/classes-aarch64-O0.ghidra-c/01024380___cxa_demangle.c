
char * __cxa_demangle(char *MangledName,char *Buf,size_t *N,int *Status)

{
  Node **ppNVar1;
  Node **ppNVar2;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **ppPVar3;
  ForwardTemplateReference **ppFVar4;
  Node **ppNVar5;
  ushort uVar6;
  bool bVar7;
  bool bVar8;
  undefined8 uVar9;
  BlockMeta *pBVar10;
  size_t sVar11;
  Node *pNVar12;
  Node *pNVar13;
  BlockMeta *pBVar14;
  bool ParseParams;
  int iVar15;
  size_t sVar16;
  long lVar17;
  ulong uVar18;
  byte *pbVar19;
  char *pcVar20;
  Node *local_13e0;
  char *local_13d8;
  ulong local_13d0;
  size_t local_13c8;
  undefined8 local_13c0;
  undefined4 local_13b8;
  undefined1 local_13b4;
  undefined1 local_13b0 [778];
  bool local_10a6;
  size_t local_10a0;
  uint local_1098 [6];
  BlockMeta local_1080 [256];
  BlockMeta *local_80;
  
                    /* Unresolved local var: Demangler Parser@[DW_OP_breg31(sp): +80]
                       Unresolved local var: int InternalStatus@[???]
                       Unresolved local var: Node * AST@[???] */
  if ((MangledName == (char *)0x0) || ((Buf != (char *)0x0 && (N == (size_t *)0x0)))) {
    if (Status == (int *)0x0) {
      return (char *)0x0;
    }
    *Status = -3;
    return (char *)0x0;
  }
  sVar11 = strlen(MangledName);
  local_13b0._8_8_ = MangledName + sVar11;
  local_13b0._32_8_ = local_13b0 + 0x128;
  ppNVar1 = (Node **)(local_13b0 + 0x28);
  local_13b0._312_8_ = local_13b0 + 0x240;
  ppNVar2 = (Node **)(local_13b0 + 600);
  local_13b0._592_8_ = local_13b0 + 0x298;
  ppPVar3 = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **)
            (local_13b0 + 0x2b0);
  local_13b0._680_8_ = local_13b0 + 0x2d0;
  ppFVar4 = (ForwardTemplateReference **)(local_13b0 + 0x2e8);
  local_13b0._736_8_ = local_13b0 + 0x308;
                    /* Unresolved local var: Node * Ty@[???] */
  local_13b0._96_8_ = (Node *)0x0;
  local_13b0._88_8_ = (Node *)0x0;
  local_13b0._112_8_ = (Node *)0x0;
  local_13b0._104_8_ = (Node *)0x0;
  local_13b0._128_8_ = (Node *)0x0;
  local_13b0._120_8_ = (Node *)0x0;
  local_13b0._144_8_ = (Node *)0x0;
  local_13b0._136_8_ = (Node *)0x0;
  local_13b0._160_8_ = (Node *)0x0;
  local_13b0._152_8_ = (Node *)0x0;
  local_13b0._176_8_ = (Node *)0x0;
  local_13b0._168_8_ = (Node *)0x0;
  local_13b0._192_8_ = (Node *)0x0;
  local_13b0._184_8_ = (Node *)0x0;
  local_13b0._208_8_ = (Node *)0x0;
  local_13b0._200_8_ = (Node *)0x0;
  local_13b0._224_8_ = (Node *)0x0;
  local_13b0._216_8_ = (Node *)0x0;
  local_13b0._240_8_ = (Node *)0x0;
  local_13b0._232_8_ = (Node *)0x0;
  local_13b0._256_8_ = (Node *)0x0;
  local_13b0._248_8_ = (Node *)0x0;
  ppNVar5 = (Node **)(local_13b0 + 0x140);
  local_13b0[0x308] = true;
  local_13b0[0x309] = false;
  local_13b0._272_8_ = (Node *)0x0;
  local_13b0._264_8_ = (Node *)0x0;
  local_13b0._288_8_ = (Node *)0x0;
  local_13b0._280_8_ = (Node *)0x0;
  local_13b0._48_8_ = (Node *)0x0;
  local_13b0._40_8_ = (Node *)0x0;
  local_13b0._64_8_ = (Node *)0x0;
  local_13b0._56_8_ = (Node *)0x0;
  local_13b0._80_8_ = (Node *)0x0;
  local_13b0._72_8_ = (Node *)0x0;
  local_13b0._328_8_ = (Node *)0x0;
  local_13b0._320_8_ = (Node *)0x0;
  local_13b0._344_8_ = (Node *)0x0;
  local_13b0._336_8_ = (Node *)0x0;
  local_13b0._360_8_ = (Node *)0x0;
  local_13b0._352_8_ = (Node *)0x0;
  local_13b0._376_8_ = (Node *)0x0;
  local_13b0._368_8_ = (Node *)0x0;
  local_13b0._392_8_ = (Node *)0x0;
  local_13b0._384_8_ = (Node *)0x0;
  local_13b0._408_8_ = (Node *)0x0;
  local_13b0._400_8_ = (Node *)0x0;
  local_13b0._424_8_ = (Node *)0x0;
  local_13b0._416_8_ = (Node *)0x0;
  local_13b0._440_8_ = (Node *)0x0;
  local_13b0._432_8_ = (Node *)0x0;
  local_13b0._456_8_ = (Node *)0x0;
  local_13b0._448_8_ = (Node *)0x0;
  local_13b0._472_8_ = (Node *)0x0;
  local_13b0._464_8_ = (Node *)0x0;
  local_13b0._488_8_ = (Node *)0x0;
  local_13b0._480_8_ = (Node *)0x0;
  local_13b0._504_8_ = (Node *)0x0;
  local_13b0._496_8_ = (Node *)0x0;
  local_13b0._520_8_ = (Node *)0x0;
  local_13b0._512_8_ = (Node *)0x0;
  local_13b0._536_8_ = (Node *)0x0;
  local_13b0._528_8_ = (Node *)0x0;
  local_13b0._552_8_ = (Node *)0x0;
  local_13b0._544_8_ = (Node *)0x0;
  local_13b0._568_8_ = (Node *)0x0;
  local_13b0._560_8_ = (Node *)0x0;
  local_13b0._608_8_ = (Node *)0x0;
  local_13b0._600_8_ = (Node *)0x0;
  local_13b0._624_8_ = (Node *)0x0;
  local_13b0._616_8_ = (Node *)0x0;
  local_13b0._640_8_ = (Node *)0x0;
  local_13b0._632_8_ = (Node *)0x0;
  local_13b0._656_8_ = (Node *)0x0;
  local_13b0._648_8_ = (Node *)0x0;
  local_13b0._696_8_ = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  local_13b0._688_8_ = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  local_13b0._712_8_ = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  local_13b0._704_8_ = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  local_13b0._752_8_ = (ForwardTemplateReference *)0x0;
  local_13b0._744_8_ = (ForwardTemplateReference *)0x0;
  local_13b0._768_8_ = (ForwardTemplateReference *)0x0;
  local_13b0._760_8_ = (ForwardTemplateReference *)0x0;
  local_10a6 = false;
  local_10a0 = 0xffffffffffffffff;
  local_1098[2] = 0;
  local_1098[0] = 0;
  local_1098[1] = 0;
  local_1080[0].Current = 0;
  local_1080[0].Next = (BlockMeta *)0x0;
  local_13b0._16_8_ = ppNVar1;
  local_13b0._24_8_ = ppNVar1;
  local_13b0._296_8_ = ppNVar5;
  local_13b0._304_8_ = ppNVar5;
  local_13b0._576_8_ = ppNVar2;
  local_13b0._584_8_ = ppNVar2;
  local_13b0._664_8_ = ppPVar3;
  local_13b0._672_8_ = ppPVar3;
  local_13b0._720_8_ = ppFVar4;
  local_13b0._728_8_ = ppFVar4;
  local_80 = local_1080;
  if (sVar11 < 2) {
LAB_0102455c:
                    /* try { // try from 0102455c to 01024713 has its CatchHandler @ 0102490c */
    local_13b0._0_8_ = MangledName;
    pNVar12 = anon_unknown.dwarf_34aa::itanium_demangle::
              AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
              ::parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                           *)local_13b0);
    if (local_13b0._8_8_ == local_13b0._0_8_) {
LAB_01024828:
      if (pNVar12 != (Node *)0x0) goto LAB_01024830;
    }
  }
  else {
                    /* Unresolved local var: size_type __rlen@[???] */
    if (*(short *)MangledName == 0x5a5f) {
      lVar17 = 2;
LAB_0102463c:
      local_13b0._0_8_ = MangledName + lVar17;
                    /* Unresolved local var: Node * Encoding@[???] */
      pNVar13 = anon_unknown.dwarf_34aa::itanium_demangle::
                AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                ::parseEncoding((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                                 *)local_13b0,ParseParams);
      pBVar10 = local_80;
      uVar9 = local_13b0._0_8_;
      if (pNVar13 == (Node *)0x0) goto LAB_01024570;
      lVar17 = local_13b0._8_8_ - local_13b0._0_8_;
      pNVar12 = pNVar13;
      if (lVar17 != 0) {
        if (*(byte *)local_13b0._0_8_ != 0x2e) goto LAB_01024570;
        sVar16 = local_80->Current;
        if (sVar16 - 0xfc0 < 0xfffffffffffff00f || sVar16 == 0xffffffffffffffcf) {
                    /* Unresolved local var: char * NewMeta@[???] */
          pBVar14 = malloc(0x1000);
          if (pBVar14 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
            std::terminate();
          }
          sVar16 = 0;
          pBVar14->Next = pBVar10;
          pBVar14->Current = 0;
          local_80 = pBVar14;
        }
        local_80->Current = sVar16 + 0x30;
        pNVar12 = (Node *)((long)&local_80[1].Next + sVar16);
        pNVar12->_vptr_Node = (_func_int **)&PTR_hasRHSComponentSlow_0105e588;
        uVar6 = *(ushort *)((long)&local_80[1].Current + sVar16 + 1);
        *(Node **)((long)&local_80[2].Next + sVar16) = pNVar13;
        *(undefined8 *)((long)&local_80[2].Current + sVar16) = uVar9;
        *(undefined1 *)((long)&local_80[1].Current + sVar16) = 1;
        *(long *)((long)&local_80[3].Next + sVar16) = lVar17;
        *(ushort *)((long)&local_80[1].Current + sVar16 + 1) = uVar6 & 0xf000 | 0x540;
        local_13b0._0_8_ = local_13b0._8_8_;
      }
LAB_01024830:
                    /* Unresolved local var: OutputBuffer O@[???] */
      if (Buf == (char *)0x0) {
        local_13c8 = 0;
      }
      else {
        local_13c8 = *N;
      }
      local_13e0 = (Node *)&PTR__OutputBuffer_0105c068;
      local_13d0 = 0;
      local_13b8 = 0;
      local_13c0 = 0xffffffffffffffff;
      local_13b4 = 0;
                    /* try { // try from 01024868 to 01024897 has its CatchHandler @ 01024908 */
      local_13d8 = Buf;
      (*pNVar12->_vptr_Node[8])(pNVar12,&local_13e0);
      if (pNVar12->RHSComponentCache != 1) {
        (**(code **)&local_13e0[1].K)(&local_13e0,pNVar12);
      }
                    /* Unresolved local var: size_t Need@[???] */
      uVar18 = local_13d0 + 1;
      if (local_13c8 < uVar18) {
        local_13c8 = local_13c8 * 2;
        if (local_13c8 <= local_13d0 + 0x3e1) {
          local_13c8 = local_13d0 + 0x3e1;
        }
        local_13d8 = realloc(local_13d8,local_13c8);
        if (local_13d8 == (char *)0x0) {
                    /* WARNING: Subroutine does not return */
          abort();
        }
        uVar18 = local_13d0 + 1;
      }
      local_13d8[local_13d0] = '\0';
      if (N != (size_t *)0x0) {
        *N = uVar18;
      }
      iVar15 = 0;
      local_13d0 = uVar18;
      pcVar20 = local_13d8;
      goto joined_r0x010248f8;
    }
    if (sVar11 == 2) goto LAB_0102455c;
                    /* Unresolved local var: size_type __rlen@[???] */
    if (*(short *)MangledName == 0x5f5f && MangledName[2] == 'Z') {
      lVar17 = 3;
      goto LAB_0102463c;
    }
    if (sVar11 < 4) goto LAB_0102455c;
                    /* Unresolved local var: size_type __rlen@[???] */
    if (*(int *)MangledName == 0x5a5f5f5f) {
      lVar17 = 4;
    }
    else {
                    /* Unresolved local var: size_type __rlen@[???] */
      if ((sVar11 == 4) || (*(int *)MangledName != 0x5f5f5f5f || MangledName[4] != 'Z'))
      goto LAB_0102455c;
      lVar17 = 5;
    }
    local_13b0._0_8_ = MangledName + lVar17;
                    /* Unresolved local var: Node * Encoding@[???]
                       Unresolved local var: bool RequireNumber@[???] */
    local_13e0 = anon_unknown.dwarf_34aa::itanium_demangle::
                 AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                 ::parseEncoding((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                                  *)local_13b0,ParseParams);
                    /* Unresolved local var: size_type __rlen@[???] */
    if (((local_13e0 != (Node *)0x0) && (0xc < (ulong)(local_13b0._8_8_ - local_13b0._0_8_))) &&
       (*(long *)local_13b0._0_8_ == 0x695f6b636f6c625f &&
        *(long *)(local_13b0._0_8_ + 5) == 0x656b6f766e695f6b)) {
      pbVar19 = (byte *)(local_13b0._0_8_ + 0xd);
      if ((pbVar19 == (byte *)local_13b0._8_8_) || (*pbVar19 != 0x5f)) {
        bVar7 = false;
        local_13b0._0_8_ = pbVar19;
      }
      else {
        bVar7 = true;
        local_13b0._0_8_ = (byte *)(local_13b0._0_8_ + 0xe);
      }
      uVar9 = local_13b0._0_8_;
                    /* Unresolved local var: char * Tmp@[DW_OP_reg9(x9)] */
      bVar8 = bVar7;
      if ((local_13b0._8_8_ != local_13b0._0_8_) && (*(byte *)local_13b0._0_8_ - 0x30 < 10)) {
        do {
          if (9 < *(byte *)local_13b0._0_8_ - 0x30) {
            pbVar19 = (byte *)local_13b0._0_8_;
            goto LAB_010247ec;
          }
          local_13b0._0_8_ = local_13b0._0_8_ + 1;
        } while (local_13b0._0_8_ != local_13b0._8_8_);
        pbVar19 = (byte *)local_13b0._8_8_;
LAB_010247ec:
        bVar8 = false;
        if (pbVar19 == (byte *)uVar9) {
          bVar8 = bVar7;
        }
      }
      if (!bVar8) {
        if (local_13b0._8_8_ != local_13b0._0_8_) {
          if (*(byte *)local_13b0._0_8_ != 0x2e) goto LAB_01024570;
          local_13b0._0_8_ = local_13b0._8_8_;
        }
        pNVar12 = anon_unknown.dwarf_34aa::itanium_demangle::
                  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                  ::
                  make<(anonymous_namespace)::itanium_demangle::SpecialName,_const_char_(&)[34],_(anonymous_namespace)::itanium_demangle::Node_*&>
                            ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
                              *)local_13b0,(char (*) [34])"invocation function for block in ",
                             &local_13e0);
        goto LAB_01024828;
      }
    }
  }
LAB_01024570:
  pcVar20 = (char *)0x0;
  iVar15 = -2;
joined_r0x010248f8:
  pBVar10 = local_80;
  if (Status != (int *)0x0) {
    *Status = iVar15;
  }
  while (local_80 = pBVar10, local_80 != (BlockMeta *)0x0) {
    while( true ) {
                    /* Unresolved local var: BlockMeta * Tmp@[DW_OP_reg0(x0)] */
      pBVar10 = local_80->Next;
      if (local_80 == local_1080) break;
      pBVar10 = local_80;
      local_80 = local_80->Next;
      free(pBVar10);
      if (local_80 == (BlockMeta *)0x0) goto LAB_010245b0;
    }
  }
LAB_010245b0:
  local_1080[0].Next = (BlockMeta *)0x0;
  local_1080[0].Current = 0;
  local_80 = local_1080;
  if ((ForwardTemplateReference **)local_13b0._720_8_ != ppFVar4) {
    free((void *)local_13b0._720_8_);
  }
  if ((PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **)local_13b0._664_8_ !=
      ppPVar3) {
    free((void *)local_13b0._664_8_);
  }
  if ((Node **)local_13b0._576_8_ != ppNVar2) {
    free((void *)local_13b0._576_8_);
  }
  if ((Node **)local_13b0._296_8_ != ppNVar5) {
    free((void *)local_13b0._296_8_);
  }
  if ((Node **)local_13b0._16_8_ != ppNVar1) {
    free((void *)local_13b0._16_8_);
  }
  return pcVar20;
}

