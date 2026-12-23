
/* WARNING: Function: ___chkstk_ms replaced with injection: alloca_probe */

char * __cdecl __cxa_demangle(char *param_1,char *param_2,ulong64 *param_3,int *param_4)

{
  bool bVar1;
  undefined8 uVar2;
  BlockMeta *pBVar3;
  ulong64 uVar4;
  Node *pNVar5;
  BlockMeta *pBVar6;
  longlong lVar7;
  int iVar8;
  undefined1 uVar9;
  uint uVar10;
  ForwardTemplateReference **ppFVar11;
  char *pcVar12;
  ulonglong uVar13;
  longlong *plVar14;
  undefined1 local_13b8 [778];
  bool local_10ae;
  ulong64 local_10a8;
  uint local_10a0 [6];
  BlockMeta local_1088 [256];
  BlockMeta *local_88;
  Node *local_78;
  Node *local_70;
  char *local_68;
  ulonglong local_60;
  size_t local_58;
  undefined8 local_50;
  ulonglong local_48;
  
  local_48 = 0x140036f76;
  if ((param_1 == (char *)0x0) || (param_3 == (ulong64 *)0x0 && param_2 != (char *)0x0)) {
    if (param_4 != (int *)0x0) {
      *param_4 = -3;
    }
    return (char *)0x0;
  }
  uVar4 = strlen(param_1);
  local_13b8._8_8_ = param_1 + uVar4;
  local_13b8._16_8_ = local_13b8 + 0x28;
  local_13b8._32_8_ = local_13b8 + 0x128;
  local_13b8._40_8_ = (Node *)0x0;
  local_13b8._48_8_ = (Node *)0x0;
  local_13b8._56_8_ = (Node *)0x0;
  local_13b8._64_8_ = (Node *)0x0;
  local_13b8._72_8_ = (Node *)0x0;
  local_13b8._80_8_ = (Node *)0x0;
  local_13b8._88_8_ = (Node *)0x0;
  local_13b8._96_8_ = (Node *)0x0;
  local_13b8._104_8_ = (Node *)0x0;
  local_13b8._112_8_ = (Node *)0x0;
  local_13b8._120_8_ = (Node *)0x0;
  local_13b8._128_8_ = (Node *)0x0;
  local_13b8._136_8_ = (Node *)0x0;
  local_13b8._144_8_ = (Node *)0x0;
  local_13b8._152_8_ = (Node *)0x0;
  local_13b8._160_8_ = (Node *)0x0;
  local_13b8._168_8_ = (Node *)0x0;
  local_13b8._176_8_ = (Node *)0x0;
  local_13b8._184_8_ = (Node *)0x0;
  local_13b8._192_8_ = (Node *)0x0;
  local_13b8._200_8_ = (Node *)0x0;
  local_13b8._208_8_ = (Node *)0x0;
  local_13b8._216_8_ = (Node *)0x0;
  local_13b8._224_8_ = (Node *)0x0;
  local_13b8._232_8_ = (Node *)0x0;
  local_13b8._240_8_ = (Node *)0x0;
  local_13b8._248_8_ = (Node *)0x0;
  local_13b8._256_8_ = (Node *)0x0;
  local_13b8._264_8_ = (Node *)0x0;
  local_13b8._272_8_ = (Node *)0x0;
  local_13b8._280_8_ = (Node *)0x0;
  local_13b8._288_8_ = (Node *)0x0;
  local_13b8._296_8_ = local_13b8 + 0x140;
  local_13b8._312_8_ = local_13b8 + 0x240;
  local_13b8._320_8_ = (Node *)0x0;
  local_13b8._328_8_ = (Node *)0x0;
  local_13b8._336_8_ = (Node *)0x0;
  local_13b8._344_8_ = (Node *)0x0;
  local_13b8._352_8_ = (Node *)0x0;
  local_13b8._360_8_ = (Node *)0x0;
  local_13b8._368_8_ = (Node *)0x0;
  local_13b8._376_8_ = (Node *)0x0;
  local_13b8._384_8_ = (Node *)0x0;
  local_13b8._392_8_ = (Node *)0x0;
  local_13b8._400_8_ = (Node *)0x0;
  local_13b8._408_8_ = (Node *)0x0;
  local_13b8._416_8_ = (Node *)0x0;
  local_13b8._424_8_ = (Node *)0x0;
  local_13b8._432_8_ = (Node *)0x0;
  local_13b8._440_8_ = (Node *)0x0;
  local_13b8._448_8_ = (Node *)0x0;
  local_13b8._456_8_ = (Node *)0x0;
  local_13b8._464_8_ = (Node *)0x0;
  local_13b8._472_8_ = (Node *)0x0;
  local_13b8._480_8_ = (Node *)0x0;
  local_13b8._488_8_ = (Node *)0x0;
  local_13b8._496_8_ = (Node *)0x0;
  local_13b8._504_8_ = (Node *)0x0;
  local_13b8._512_8_ = (Node *)0x0;
  local_13b8._520_8_ = (Node *)0x0;
  local_13b8._528_8_ = (Node *)0x0;
  local_13b8._536_8_ = (Node *)0x0;
  local_13b8._544_8_ = (Node *)0x0;
  local_13b8._552_8_ = (Node *)0x0;
  local_13b8._560_8_ = (Node *)0x0;
  local_13b8._568_8_ = (Node *)0x0;
  local_13b8._576_8_ = local_13b8 + 600;
  local_13b8._592_8_ = local_13b8 + 0x298;
  local_13b8._600_8_ = (Node *)0x0;
  local_13b8._608_8_ = (Node *)0x0;
  local_13b8._616_8_ = (Node *)0x0;
  local_13b8._624_8_ = (Node *)0x0;
  local_13b8._632_8_ = (Node *)0x0;
  local_13b8._640_8_ = (Node *)0x0;
  local_13b8._648_8_ = (Node *)0x0;
  local_13b8._656_8_ = (Node *)0x0;
  local_13b8._664_8_ = local_13b8 + 0x2b0;
  local_13b8._680_8_ = local_13b8 + 0x2d0;
  local_13b8._688_8_ = (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  local_13b8._696_8_ = (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  local_13b8._704_8_ = (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  local_13b8._712_8_ = (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  local_13b8._720_8_ = local_13b8 + 0x2e8;
  local_13b8._736_8_ = local_13b8 + 0x308;
  local_13b8._760_8_ = (ForwardTemplateReference *)0x0;
  local_13b8._768_8_ = (ForwardTemplateReference *)0x0;
  local_13b8._744_8_ = (ForwardTemplateReference *)0x0;
  local_13b8._752_8_ = (ForwardTemplateReference *)0x0;
  local_13b8[0x308] = true;
  local_13b8[0x309] = false;
  local_10ae = false;
  local_10a8 = 0xffffffffffffffff;
  local_10a0[2] = 0;
  local_10a0[0] = 0;
  local_10a0[1] = 0;
  local_1088[0].Next = (BlockMeta *)0x0;
  local_1088[0].Current = 0;
  local_13b8._24_8_ = local_13b8._16_8_;
  local_13b8._304_8_ = local_13b8._296_8_;
  local_13b8._584_8_ = local_13b8._576_8_;
  local_13b8._672_8_ = local_13b8._664_8_;
  local_13b8._728_8_ = local_13b8._720_8_;
  local_88 = local_1088;
  if (uVar4 < 2) {
LAB_140037200:
    local_13b8._0_8_ = param_1;
    pNVar5 = `anonymous_namespace'::itanium_demangle::
             AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
             ::parseType((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                          *)local_13b8);
    if (local_13b8._8_8_ == local_13b8._0_8_) {
joined_r0x00014003761e:
      if (pNVar5 != (Node *)0x0) goto LAB_1400373a3;
    }
    iVar8 = -2;
    pcVar12 = (char *)0x0;
  }
  else {
    if (*(short *)param_1 != 0x5a5f) {
      if (uVar4 == 2) goto LAB_140037200;
      uVar10 = *(ushort *)param_1 ^ 0x5f5f;
      uVar9 = (undefined1)uVar10;
      if (param_1[2] == 'Z' && (short)uVar10 == 0) {
        lVar7 = 3;
        ppFVar11 = (ForwardTemplateReference **)(ulonglong)uVar10;
        goto LAB_14003722f;
      }
      if (uVar4 < 4) goto LAB_140037200;
      if (*(int *)param_1 == 0x5a5f5f5f) {
        lVar7 = 4;
      }
      else {
        if ((uVar4 == 4) || (param_1[4] != 'Z' || *(int *)param_1 != 0x5f5f5f5f))
        goto LAB_140037200;
        lVar7 = 5;
        uVar9 = false;
      }
      local_13b8._0_8_ = param_1 + lVar7;
      local_70 = `anonymous_namespace'::itanium_demangle::
                 AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
                 ::parseEncoding((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                                  *)local_13b8,(bool)uVar9);
      if (((local_70 != (Node *)0x0) && (0xc < (ulonglong)(local_13b8._8_8_ - local_13b8._0_8_))) &&
         (*(longlong *)(local_13b8._0_8_ + 5) == 0x656b6f766e695f6b &&
          *(longlong *)local_13b8._0_8_ == 0x695f6b636f6c625f)) {
        plVar14 = (longlong *)(local_13b8._0_8_ + 0xd);
        if ((plVar14 == (longlong *)local_13b8._8_8_) || (*(char *)plVar14 != '_')) {
          bVar1 = false;
          local_13b8._0_8_ = plVar14;
        }
        else {
          bVar1 = true;
          local_13b8._0_8_ = (longlong *)(local_13b8._0_8_ + 0xe);
        }
        uVar2 = local_13b8._0_8_;
        if ((local_13b8._8_8_ != local_13b8._0_8_) && ((int)*(char *)local_13b8._0_8_ - 0x30U < 10))
        {
          do {
            if (9 < (int)*(char *)local_13b8._0_8_ - 0x30U) {
              plVar14 = (longlong *)local_13b8._0_8_;
              goto LAB_1400375df;
            }
            local_13b8._0_8_ = local_13b8._0_8_ + 1;
          } while (local_13b8._0_8_ != local_13b8._8_8_);
          plVar14 = (longlong *)local_13b8._8_8_;
LAB_1400375df:
          bVar1 = (bool)(bVar1 & plVar14 == (longlong *)uVar2);
        }
        if (!bVar1) {
          if (local_13b8._8_8_ != local_13b8._0_8_) {
            if ((char)*(longlong *)local_13b8._0_8_ != '.') goto LAB_140037398;
            local_13b8._0_8_ = local_13b8._8_8_;
          }
          pNVar5 = `anonymous_namespace'::itanium_demangle::
                   AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
                   ::
                   make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[34],_anonymous_namespace_::itanium_demangle::Node_*&>
                             ((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                               *)local_13b8,(char (*) [34])"invocation function for block in ",
                              &local_70);
          goto joined_r0x00014003761e;
        }
      }
LAB_140037398:
      pNVar5 = (Node *)0x0;
      goto joined_r0x00014003761e;
    }
    lVar7 = 2;
    ppFVar11 = (ForwardTemplateReference **)local_13b8._736_8_;
LAB_14003722f:
    local_13b8._0_8_ = param_1 + lVar7;
    pNVar5 = `anonymous_namespace'::itanium_demangle::
             AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
             ::parseEncoding((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                              *)local_13b8,SUB81(ppFVar11,0));
    pBVar3 = local_88;
    uVar2 = local_13b8._0_8_;
    iVar8 = -2;
    if (pNVar5 == (Node *)0x0) {
      pcVar12 = (char *)0x0;
      goto LAB_1400374a6;
    }
    lVar7 = local_13b8._8_8_ - local_13b8._0_8_;
    if (lVar7 != 0) {
      if (*(char *)local_13b8._0_8_ != '.') {
        pcVar12 = (char *)0x0;
        goto LAB_1400374a6;
      }
      uVar4 = local_88->Current;
      if (uVar4 - 0xfc0 < 0xfffffffffffff010) {
        local_78 = pNVar5;
        pBVar6 = malloc(0x1000);
        if (pBVar6 == (BlockMeta *)0x0) {
                    /* WARNING: Subroutine does not return */
          std::terminate();
        }
        pBVar6->Next = pBVar3;
        pBVar6->Current = 0;
        uVar4 = 0;
        pNVar5 = local_78;
        local_88 = pBVar6;
      }
      local_88->Current = uVar4 + 0x30;
      *(undefined2 *)((longlong)&local_88[1].Current + uVar4) = 0x4001;
      *(byte *)((longlong)&local_88[1].Current + uVar4 + 2) =
           *(byte *)((longlong)&local_88[1].Current + uVar4 + 2) & 0xf0 | 5;
      *(undefined ***)((longlong)&local_88[1].Next + uVar4) = &PTR_hasRHSComponentSlow_1400645a8;
      *(Node **)((longlong)&local_88[2].Next + uVar4) = pNVar5;
      pNVar5 = (Node *)((longlong)&local_88[1].Next + uVar4);
      *(undefined8 *)((longlong)&local_88[2].Current + uVar4) = uVar2;
      *(longlong *)((longlong)&local_88[3].Next + uVar4) = lVar7;
      local_13b8._0_8_ = local_13b8._8_8_;
    }
LAB_1400373a3:
    if (param_2 == (char *)0x0) {
      local_58 = 0;
    }
    else {
      local_58 = *param_3;
    }
    local_70 = (Node *)&PTR__OutputBuffer_140060a10;
    local_60 = 0;
    local_50 = 0xffffffffffffffff;
    local_48 = local_48 & 0xffffff0000000000;
    local_68 = param_2;
    (**(code **)(pNVar5->_padding_ + 0x40))(pNVar5,&local_70);
    if (pNVar5->RHSComponentCache != No) {
      (**(code **)&local_70[1].K)(&local_70);
    }
    uVar13 = local_60 + 1;
    if (local_58 < uVar13) {
      local_58 = local_58 * 2;
      if (local_58 <= local_60 + 0x3e1) {
        local_58 = local_60 + 0x3e1;
      }
      local_68 = realloc(local_68,local_58);
      if (local_68 == (char *)0x0) {
                    /* WARNING: Subroutine does not return */
        abort();
      }
      uVar13 = local_60 + 1;
    }
    local_68[local_60] = '\0';
    if (param_3 != (ulong64 *)0x0) {
      *param_3 = uVar13;
    }
    iVar8 = 0;
    pcVar12 = local_68;
    local_60 = uVar13;
  }
LAB_1400374a6:
  if (param_4 != (int *)0x0) {
    *param_4 = iVar8;
  }
  while (pBVar3 = local_88, pBVar3 != (BlockMeta *)0x0) {
    local_88 = pBVar3->Next;
    if (pBVar3 != local_1088) {
      free(pBVar3);
    }
  }
  local_1088[0].Next = (BlockMeta *)0x0;
  local_1088[0].Current = 0;
  local_88 = local_1088;
  if ((undefined1 *)local_13b8._720_8_ != local_13b8 + 0x2e8) {
    free((void *)local_13b8._720_8_);
  }
  if ((undefined1 *)local_13b8._664_8_ != local_13b8 + 0x2b0) {
    free((void *)local_13b8._664_8_);
  }
  if ((undefined1 *)local_13b8._576_8_ != local_13b8 + 600) {
    free((void *)local_13b8._576_8_);
  }
  if ((undefined1 *)local_13b8._296_8_ != local_13b8 + 0x140) {
    free((void *)local_13b8._296_8_);
  }
  if ((undefined1 *)local_13b8._16_8_ != local_13b8 + 0x28) {
    free((void *)local_13b8._16_8_);
  }
  return pcVar12;
}

