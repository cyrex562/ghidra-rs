
Node * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::parseEncoding(AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                *this,bool param_1)

{
  byte bVar1;
  ForwardTemplateReference **ppFVar2;
  PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **ppPVar3;
  PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *pPVar4;
  Node **ppNVar5;
  BlockMeta *pBVar6;
  Node **_Memory;
  undefined8 uVar7;
  bool bVar8;
  uint uVar9;
  char *pcVar10;
  byte *pbVar11;
  Node *pNVar12;
  Node *pNVar13;
  BlockMeta *pBVar14;
  Node **ppNVar15;
  byte *pbVar16;
  Node **ppNVar17;
  char *pcVar18;
  undefined1 uVar19;
  ulonglong uVar20;
  ulonglong uVar21;
  uint *puVar22;
  Node **ppNVar23;
  longlong lVar24;
  ulong64 uVar25;
  bool bVar26;
  SaveTemplateParams local_138;
  Node *local_a0;
  ulong64 local_98;
  Node *local_90;
  Node *local_88;
  Node *local_80;
  NodeArray local_78;
  NameState local_60;
  
  SaveTemplateParams::SaveTemplateParams(&local_138,this);
  pbVar11 = (byte *)this->First;
  uVar20 = (longlong)this->Last - (longlong)pbVar11;
  if (uVar20 == 0) {
LAB_1400378ba:
    local_60._0_8_ = ((ulonglong)local_60._0_8_ >> 0x10 & 0xffff) << 0x10;
    local_60.ReferenceQualifier = FrefQualNone;
    local_60.ForwardTemplateRefsBegin =
         (longlong)(this->ForwardTemplateRefs).Last - (longlong)(this->ForwardTemplateRefs).First >>
         3;
    local_60.HasExplicitObjectParameter = false;
    local_a0 = parseName(this,&local_60);
    if (local_a0 == (Node *)0x0) goto LAB_140038148;
    ppFVar2 = (this->ForwardTemplateRefs).First;
    pNVar12 = (Node *)((longlong)(this->ForwardTemplateRefs).Last - (longlong)ppFVar2 >> 3);
    if (local_60.ForwardTemplateRefsBegin < pNVar12) {
      ppPVar3 = (this->TemplateParams).First;
      if ((ppPVar3 == (this->TemplateParams).Last) ||
         (pPVar4 = *ppPVar3,
         pPVar4 == (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0))
      goto LAB_140038148;
      ppNVar23 = pPVar4->First;
      ppNVar5 = pPVar4->Last;
      pNVar13 = (Node *)local_60.ForwardTemplateRefsBegin;
      do {
        uVar20 = ppFVar2[(longlong)pNVar13]->Index;
        if ((ulonglong)((longlong)ppNVar5 - (longlong)ppNVar23 >> 3) <= uVar20) goto LAB_140038148;
        ppFVar2[(longlong)pNVar13]->Ref = ppNVar23[uVar20];
        pNVar13 = (Node *)((longlong)&pNVar13->_padding_ + 1);
      } while (pNVar12 != pNVar13);
    }
    (this->ForwardTemplateRefs).Last = ppFVar2 + local_60.ForwardTemplateRefsBegin;
    pbVar16 = (byte *)this->First;
    pbVar11 = (byte *)this->Last;
    pNVar12 = local_a0;
    if ((pbVar11 == pbVar16) ||
       ((*pbVar16 - 0x2e < 0x32 &&
        ((0x2000000800001U >> ((ulonglong)(*pbVar16 - 0x2e) & 0x3f) & 1) != 0))))
    goto LAB_14003814a;
    local_90 = (Node *)0x0;
    if ((0xc < (ulonglong)((longlong)pbVar11 - (longlong)pbVar16)) &&
       (*(longlong *)(pbVar16 + 5) == 0x4966695f656c6261 &&
        *(longlong *)pbVar16 == 0x6c62616e65396155)) {
      pbVar16 = pbVar16 + 0xd;
      this->First = (char *)pbVar16;
      ppNVar23 = (this->Names).Last;
      ppNVar5 = (this->Names).First;
      pNVar12 = (Node *)0x0;
      while( true ) {
        if ((pbVar16 != pbVar11) && (*pbVar16 == 0x45)) {
          this->First = (char *)(pbVar16 + 1);
          popTrailingNodeArray
                    ((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                      *)&local_78,(NodeArray *)this,(longlong)ppNVar23 - (longlong)ppNVar5 >> 3);
          local_90 = make<_anonymous_namespace_::itanium_demangle::EnableIfAttr,_anonymous_namespace_::itanium_demangle::NodeArray>
                               (this,&local_78);
          goto LAB_140037a04;
        }
        pNVar13 = parseTemplateArg(this);
        if (pNVar13 == (Node *)0x0) break;
        ppNVar15 = (this->Names).Last;
        if (ppNVar15 == (this->Names).Cap) {
          _Memory = (this->Names).First;
          uVar25 = (longlong)ppNVar15 - (longlong)_Memory;
          if (_Memory == (this->Names).Inline) {
            ppNVar17 = malloc(uVar25 * 2);
            if (ppNVar17 == (Node **)0x0) goto LAB_140038254;
            memmoveFast((uchar *)ppNVar17,(uchar *)_Memory,uVar25);
            (this->Names).First = ppNVar17;
          }
          else {
            ppNVar17 = realloc(_Memory,uVar25 * 2);
            (this->Names).First = ppNVar17;
            if (ppNVar17 == (Node **)0x0) goto LAB_140038254;
          }
          ppNVar15 = (Node **)((longlong)ppNVar17 + uVar25);
          (this->Names).Cap = ppNVar17 + ((longlong)uVar25 >> 2);
        }
        (this->Names).Last = ppNVar15 + 1;
        *ppNVar15 = pNVar13;
        pbVar16 = (byte *)this->First;
        pbVar11 = (byte *)this->Last;
      }
      goto LAB_14003814a;
    }
LAB_140037a04:
    local_88 = (Node *)0x0;
    if (((local_60.CtorDtorConversion == false) && (local_60.EndsWithTemplateArgs != false)) &&
       (local_88 = parseType(this), local_88 == (Node *)0x0)) goto LAB_140038148;
    bVar26 = local_60.HasExplicitObjectParameter;
    local_78.Elements = (Node **)0x0;
    local_78.NumElements = 0;
    pcVar10 = this->First;
    pcVar18 = this->Last;
    if ((pcVar10 == pcVar18) || (*pcVar10 != 'v')) {
      lVar24 = (longlong)(this->Names).Last - (longlong)(this->Names).First;
      local_98 = lVar24 >> 3;
      pNVar12 = (Node *)0x0;
      do {
        pNVar13 = parseType(this);
        if (pNVar13 == (Node *)0x0) goto LAB_14003814a;
        ppNVar23 = (this->Names).Last;
        if ((lVar24 == (longlong)ppNVar23 - (longlong)(this->Names).First) && (bVar26 != false)) {
          pBVar6 = (this->ASTAllocator).Alloc.BlockList;
          uVar25 = pBVar6->Current;
          pBVar14 = pBVar6;
          if (uVar25 - 0xfd0 < 0xfffffffffffff010) {
            pBVar14 = malloc(0x1000);
            if (pBVar14 == (BlockMeta *)0x0) goto LAB_140038259;
            pBVar14->Next = pBVar6;
            pBVar14->Current = 0;
            (this->ASTAllocator).Alloc.BlockList = pBVar14;
            uVar25 = 0;
          }
          pBVar14->Current = uVar25 + 0x20;
          *(undefined2 *)((longlong)&pBVar14[1].Current + uVar25) = 0x4057;
          *(byte *)((longlong)&pBVar14[1].Current + uVar25 + 2) =
               *(byte *)((longlong)&pBVar14[1].Current + uVar25 + 2) & 0xf0 | 5;
          *(undefined ***)((longlong)&pBVar14[1].Next + uVar25) = &PTR_hasRHSComponentSlow_140064418
          ;
          *(Node **)((longlong)&pBVar14[2].Next + uVar25) = pNVar13;
          pNVar13 = (Node *)((longlong)&pBVar14[1].Next + uVar25);
          ppNVar23 = (this->Names).Last;
        }
        if (ppNVar23 == (this->Names).Cap) {
          ppNVar5 = (this->Names).First;
          uVar25 = (longlong)ppNVar23 - (longlong)ppNVar5;
          if (ppNVar5 == (this->Names).Inline) {
            ppNVar15 = malloc(uVar25 * 2);
            if (ppNVar15 == (Node **)0x0) {
LAB_140038254:
                    /* WARNING: Subroutine does not return */
              abort();
            }
            memmoveFast((uchar *)ppNVar15,(uchar *)ppNVar5,uVar25);
            (this->Names).First = ppNVar15;
          }
          else {
            ppNVar15 = realloc(ppNVar5,uVar25 * 2);
            (this->Names).First = ppNVar15;
            if (ppNVar15 == (Node **)0x0) goto LAB_140038254;
          }
          ppNVar23 = (Node **)((longlong)ppNVar15 + uVar25);
          (this->Names).Cap = ppNVar15 + ((longlong)uVar25 >> 2);
        }
        (this->Names).Last = ppNVar23 + 1;
        *ppNVar23 = pNVar13;
      } while ((this->Last != this->First) &&
              ((uVar9 = (byte)*this->First - 0x2e, 0x31 < uVar9 ||
               ((0x2000800800001U >> ((ulonglong)uVar9 & 0x3f) & 1) == 0))));
      popTrailingNodeArray
                ((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                  *)&local_78,(NodeArray *)this,local_98);
      pcVar10 = this->First;
      pcVar18 = this->Last;
    }
    else {
      pcVar10 = pcVar10 + 1;
      this->First = pcVar10;
    }
    local_80 = (Node *)0x0;
    if ((pcVar10 != pcVar18) && (*pcVar10 == 'Q')) {
      this->First = pcVar10 + 1;
      bVar26 = this->HasIncompleteTemplateParameterTracking;
      this->HasIncompleteTemplateParameterTracking = true;
      local_80 = parseExpr(this);
      this->HasIncompleteTemplateParameterTracking = bVar26;
      if (local_80 == (Node *)0x0) goto LAB_140038148;
    }
    pNVar12 = make<_anonymous_namespace_::itanium_demangle::FunctionEncoding,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::NodeArray_&,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Qualifiers_&,_anonymous_namespace_::itanium_demangle::FunctionRefQual_&>
                        (this,&local_88,&local_a0,&local_78,&local_90,&local_80,
                         &local_60.CVQualifiers,&local_60.ReferenceQualifier);
LAB_1400380ff:
  }
  else {
    bVar1 = *pbVar11;
    ppNVar23 = (Node **)(ulonglong)bVar1;
    if (bVar1 == 0x47) {
      if (1 < uVar20) {
        bVar1 = pbVar11[1];
        if (bVar1 == 0x49) {
          this->First = (char *)(pbVar11 + 2);
          local_60._0_8_ = (Node *)0x0;
          bVar26 = parseModuleNameOpt(this,(ModuleName **)&local_60);
          uVar7 = local_60._0_8_;
          if ((Node *)local_60._0_8_ != (Node *)0x0 && !bVar26) {
            pBVar6 = (this->ASTAllocator).Alloc.BlockList;
            uVar25 = pBVar6->Current;
            pBVar14 = pBVar6;
            if (uVar25 - 0xfc0 < 0xfffffffffffff010) {
              pBVar14 = malloc(0x1000);
              if (pBVar14 == (BlockMeta *)0x0) {
LAB_140038259:
                    /* WARNING: Subroutine does not return */
                std::terminate();
              }
              pBVar14->Next = pBVar6;
              pBVar14->Current = 0;
              (this->ASTAllocator).Alloc.BlockList = pBVar14;
              uVar25 = 0;
            }
            pBVar14->Current = uVar25 + 0x30;
            pNVar12 = (Node *)((longlong)&pBVar14[1].Next + uVar25);
            *(undefined2 *)((longlong)&pBVar14[1].Current + uVar25) = 0x4015;
            *(byte *)((longlong)&pBVar14[1].Current + uVar25 + 2) =
                 *(byte *)((longlong)&pBVar14[1].Current + uVar25 + 2) & 0xf0 | 5;
            *(undefined ***)((longlong)&pBVar14[1].Next + uVar25) =
                 &PTR_hasRHSComponentSlow_140060c10;
            *(char **)((longlong)&pBVar14[2].Next + uVar25) = "initializer for module ";
            *(undefined8 *)((longlong)&pBVar14[2].Current + uVar25) = 0x17;
            *(undefined8 *)((longlong)&pBVar14[3].Next + uVar25) = uVar7;
            goto LAB_14003814a;
          }
        }
        else if (bVar1 == 0x52) {
          this->First = (char *)(pbVar11 + 2);
          local_60._0_8_ = parseName(this,(NameState *)0x0);
          if ((Node *)local_60._0_8_ != (Node *)0x0) {
            pbVar11 = (byte *)this->First;
            pbVar16 = (byte *)this->Last;
            bVar26 = true;
            if (pbVar16 != pbVar11) {
              bVar1 = *pbVar11;
              ppNVar23 = (Node **)(ulonglong)bVar1;
              if (('/' < (char)bVar1) &&
                 (bVar8 = (byte)(bVar1 + 0xbf) < 0x1a,
                 ppNVar23 = (Node **)(ulonglong)(bVar8 || bVar1 < 0x3a), bVar8 || bVar1 < 0x3a)) {
                do {
                  bVar1 = *pbVar11;
                  if (((char)bVar1 < '0') ||
                     (ppNVar23 = (Node **)(ulonglong)(bVar1 < 0x3a),
                     0x19 < (byte)(bVar1 + 0xbf) && bVar1 >= 0x3a)) break;
                  pbVar11 = pbVar11 + 1;
                  this->First = (char *)pbVar11;
                } while (pbVar11 != pbVar16);
                bVar26 = false;
              }
            }
            if ((pbVar11 == pbVar16) || (*pbVar11 != 0x5f)) {
              if (!bVar26) goto LAB_140038148;
            }
            else {
              this->First = (char *)(pbVar11 + 1);
            }
            pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[25],_anonymous_namespace_::itanium_demangle::Node_*&>
                                (this,&local_60.CtorDtorConversion,ppNVar23);
            goto LAB_1400380ff;
          }
        }
        else if (bVar1 == 0x56) {
          this->First = (char *)(pbVar11 + 2);
          pNVar13 = parseName(this,(NameState *)0x0);
          if (pNVar13 != (Node *)0x0) {
            pBVar6 = (this->ASTAllocator).Alloc.BlockList;
            uVar25 = pBVar6->Current;
            pBVar14 = pBVar6;
            if (uVar25 - 0xfc0 < 0xfffffffffffff010) {
              pBVar14 = malloc(0x1000);
              if (pBVar14 == (BlockMeta *)0x0) goto LAB_140038259;
              pBVar14->Next = pBVar6;
              pBVar14->Current = 0;
              (this->ASTAllocator).Alloc.BlockList = pBVar14;
              uVar25 = 0;
            }
            pBVar14->Current = uVar25 + 0x30;
            pNVar12 = (Node *)((longlong)&pBVar14[1].Next + uVar25);
            *(undefined2 *)((longlong)&pBVar14[1].Current + uVar25) = 0x4015;
            *(byte *)((longlong)&pBVar14[1].Current + uVar25 + 2) =
                 *(byte *)((longlong)&pBVar14[1].Current + uVar25 + 2) & 0xf0 | 5;
            *(undefined ***)((longlong)&pBVar14[1].Next + uVar25) =
                 &PTR_hasRHSComponentSlow_140060c10;
            *(char **)((longlong)&pBVar14[2].Next + uVar25) = "guard variable for ";
            *(undefined8 *)((longlong)&pBVar14[2].Current + uVar25) = 0x13;
            *(Node **)((longlong)&pBVar14[3].Next + uVar25) = pNVar13;
            goto LAB_14003814a;
          }
        }
      }
      goto LAB_140038148;
    }
    if (bVar1 != 0x54) goto LAB_1400378ba;
    puVar22 = (uint *)0x54;
    if ((uVar20 < 2) ||
       (uVar21 = (ulonglong)(pbVar11[1] - 0x41), uVar20 = uVar21, 0x22 < pbVar11[1] - 0x41)) {
switchD_140037885_caseD_1:
      uVar19 = (undefined1)uVar20;
      pbVar11 = pbVar11 + 1;
      this->First = (char *)pbVar11;
      if ((byte *)this->Last == pbVar11) {
        bVar26 = false;
      }
      else {
        bVar26 = *pbVar11 == 0x76;
      }
      bVar8 = parseCallOffset(this);
      if ((!bVar8) &&
         (local_60._0_8_ = parseEncoding(this,(bool)uVar19), (Node *)local_60._0_8_ != (Node *)0x0))
      {
        if (bVar26) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[18],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
        }
        else {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[22],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
        }
        goto LAB_1400380ff;
      }
    }
    else {
      puVar22 = &switchD_140037885::switchdataD_140065570;
      uVar20 = (longlong)&switchD_140037885::switchdataD_140065570 +
               (longlong)(int)(&switchD_140037885::switchdataD_140065570)[uVar21];
      uVar19 = (undefined1)uVar20;
      switch(uVar21) {
      case 0:
        this->First = (char *)(pbVar11 + 2);
        local_60._0_8_ = parseTemplateArg(this);
        if ((Node *)local_60._0_8_ != (Node *)0x0) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[31],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
          goto LAB_1400380ff;
        }
        break;
      default:
        goto switchD_140037885_caseD_1;
      case 2:
        this->First = (char *)(pbVar11 + 2);
        local_78.Elements = (Node **)parseType(this);
        if ((((Node *)local_78.Elements != (Node *)0x0) &&
            (parseNumber((AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
                          *)&local_60,(basic_string_view<char,std::__1::char_traits<char>_> *)this,
                         true), CONCAT71(local_60._9_7_,local_60.ReferenceQualifier) != 0)) &&
           ((pcVar18 = this->First, pcVar18 != this->Last && (*pcVar18 == '_')))) {
          this->First = pcVar18 + 1;
          local_60._0_8_ = parseType(this);
          if ((Node *)local_60._0_8_ != (Node *)0x0) {
            pNVar12 = make<_anonymous_namespace_::itanium_demangle::CtorVtableSpecialName,_anonymous_namespace_::itanium_demangle::Node_*&,_anonymous_namespace_::itanium_demangle::Node_*&>
                                (this,(Node **)&local_60,(Node **)&local_78);
            goto LAB_1400380ff;
          }
        }
        break;
      case 7:
        this->First = (char *)(pbVar11 + 2);
        local_60._0_8_ = parseName(this,(NameState *)0x0);
        if ((Node *)local_60._0_8_ != (Node *)0x0) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[41],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
          goto LAB_1400380ff;
        }
        break;
      case 8:
        this->First = (char *)(pbVar11 + 2);
        local_60._0_8_ = parseType(this);
        if ((Node *)local_60._0_8_ != (Node *)0x0) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[14],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
          goto LAB_1400380ff;
        }
        break;
      case 0x12:
        this->First = (char *)(pbVar11 + 2);
        local_60._0_8_ = parseType(this);
        if ((Node *)local_60._0_8_ != (Node *)0x0) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[19],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
          goto LAB_1400380ff;
        }
        break;
      case 0x13:
        this->First = (char *)(pbVar11 + 2);
        local_60._0_8_ = parseType(this);
        if ((Node *)local_60._0_8_ != (Node *)0x0) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[9],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
          goto LAB_1400380ff;
        }
        break;
      case 0x15:
        this->First = (char *)(pbVar11 + 2);
        local_60._0_8_ = parseType(this);
        if ((Node *)local_60._0_8_ != (Node *)0x0) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[12],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
          goto LAB_1400380ff;
        }
        break;
      case 0x16:
        this->First = (char *)(pbVar11 + 2);
        local_60._0_8_ = parseName(this,(NameState *)0x0);
        if ((Node *)local_60._0_8_ != (Node *)0x0) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[34],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,(char (*) [34])"thread-local wrapper routine for ",
                               (Node **)&local_60);
          goto LAB_1400380ff;
        }
        break;
      case 0x22:
        this->First = (char *)(pbVar11 + 2);
        bVar26 = parseCallOffset(this);
        if (((!bVar26) && (bVar26 = parseCallOffset(this), !bVar26)) &&
           (local_60._0_8_ = parseEncoding(this,(bool)uVar19), (Node *)local_60._0_8_ != (Node *)0x0
           )) {
          pNVar12 = make<_anonymous_namespace_::itanium_demangle::SpecialName,const_char_(&)[27],_anonymous_namespace_::itanium_demangle::Node_*&>
                              (this,&local_60.CtorDtorConversion,(Node **)puVar22);
          goto LAB_1400380ff;
        }
      }
    }
LAB_140038148:
    pNVar12 = (Node *)0x0;
  }
LAB_14003814a:
  SaveTemplateParams::~SaveTemplateParams(&local_138);
  return pNVar12;
}

