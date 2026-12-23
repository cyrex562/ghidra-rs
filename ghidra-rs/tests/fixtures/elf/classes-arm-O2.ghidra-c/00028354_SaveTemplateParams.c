
/* DWARF original prototype: void SaveTemplateParams(SaveTemplateParams * this,
   AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * TheParser) */

void __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::SaveTemplateParams::SaveTemplateParams
          (SaveTemplateParams *this,
          AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *TheParser)

{
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *pPVar1;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *pPVar2;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *pPVar3;
  Node **dest;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
  *pAVar4;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **ppPVar5;
  Node **src;
  Node **ppNVar6;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **ppPVar7;
  Node **ppNVar8;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **dest_00;
  TemplateParamList *pTVar9;
  
  ppNVar6 = (this->OldOuterParams).Inline;
  pPVar1 = *(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)
            ((undefined1  [16])0x0 + (undefined1  [16])0x4);
  pPVar2 = *(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)
            ((undefined1  [16])0x0 + (undefined1  [16])0x8);
  pPVar3 = *(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)
            ((undefined1  [16])0x0 + (undefined1  [16])0xc);
  dest_00 = (this->OldParams).Inline;
  this->Parser = TheParser;
  (this->OldParams).First = dest_00;
  *ppNVar6 = (Node *)0x0;
  (this->OldOuterParams).Inline[1] = (Node *)pPVar1;
  (this->OldOuterParams).Inline[2] = (Node *)pPVar2;
  (this->OldOuterParams).Inline[3] = (Node *)pPVar3;
  *dest_00 = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> *)0x0;
  (this->OldParams).Inline[1] = pPVar1;
  (this->OldParams).Inline[2] = pPVar2;
  (this->OldParams).Inline[3] = pPVar3;
  pTVar9 = &this->OldOuterParams;
  ppPVar7 = (TheParser->TemplateParams).Inline;
  (this->OldOuterParams).Inline[4] = (Node *)0x0;
  (this->OldOuterParams).Inline[5] = (Node *)pPVar1;
  (this->OldOuterParams).Inline[6] = (Node *)pPVar2;
  (this->OldOuterParams).Inline[7] = (Node *)pPVar3;
  ppPVar5 = (TheParser->TemplateParams).First;
  (this->OldParams).Last = dest_00;
  (this->OldParams).Cap =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)pTVar9;
  (this->OldOuterParams).Last = ppNVar6;
  (this->OldOuterParams).Cap = (Node **)(this + 1);
  pTVar9->First = ppNVar6;
  if (ppPVar5 == ppPVar7) {
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U>_**,_(anonymous_namespace)::itanium_demangle::PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U>_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???] */
                    /* Unresolved local var: size_t __count@[DW_OP_breg2(r2): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
    memmoveFast((____u8)dest_00,(____u8)ppPVar5,(int)(TheParser->TemplateParams).Last - (int)ppPVar5
               );
    ppPVar7 = (TheParser->TemplateParams).First;
    dest = (this->OldOuterParams).First;
    (this->OldParams).Last =
         (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)
         ((int)dest_00 + ((int)(TheParser->TemplateParams).Last - (int)ppPVar7));
  }
  else {
    (this->OldParams).First = ppPVar5;
    ppPVar5 = (TheParser->TemplateParams).Cap;
    (this->OldParams).Last = (TheParser->TemplateParams).Last;
    (this->OldParams).Cap = ppPVar5;
    (TheParser->TemplateParams).Cap =
         (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **)
         &TheParser->ForwardTemplateRefs;
    (TheParser->TemplateParams).First = ppPVar7;
    dest = ppNVar6;
  }
  (TheParser->TemplateParams).Last = ppPVar7;
  src = (TheParser->OuterTemplateParams).First;
  ppNVar8 = (TheParser->OuterTemplateParams).Inline;
  if (src == ppNVar8) {
    if (dest != ppNVar6) {
      free(dest);
      (this->OldOuterParams).First = ppNVar6;
      src = (TheParser->OuterTemplateParams).First;
      (this->OldOuterParams).Cap = (Node **)(this + 1);
      (this->OldOuterParams).Last = ppNVar6;
      dest = ppNVar6;
    }
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???] */
                    /* Unresolved local var: size_t __count@[DW_OP_breg2(r2): 0; DW_OP_lit2;
                       DW_OP_shra; DW_OP_stack_value] */
    memmoveFast((____u8)dest,(____u8)src,(int)(TheParser->OuterTemplateParams).Last - (int)src);
    pAVar4 = this->Parser;
    ppNVar6 = (TheParser->OuterTemplateParams).First;
    ppNVar8 = (pAVar4->OuterTemplateParams).First;
    (this->OldOuterParams).Last =
         (Node **)((int)(TheParser->OuterTemplateParams).Last +
                  ((int)(this->OldOuterParams).First - (int)ppNVar6));
    ppPVar7 = (pAVar4->TemplateParams).First;
    (TheParser->OuterTemplateParams).Last = ppNVar6;
  }
  else {
    pTVar9->First = src;
    if (dest == ppNVar6) {
      ppNVar6 = (TheParser->OuterTemplateParams).Last;
      (this->OldOuterParams).Cap = (TheParser->OuterTemplateParams).Cap;
      (TheParser->OuterTemplateParams).First = ppNVar8;
      (this->OldOuterParams).Last = ppNVar6;
      (TheParser->OuterTemplateParams).Cap = (Node **)&TheParser->TemplateParams;
    }
    else {
                    /* Unresolved local var: Node * * __t@[DW_OP_reg0(r0)] */
      (TheParser->OuterTemplateParams).First = dest;
                    /* Unresolved local var: Node * * __t@[???] */
      ppNVar6 = (this->OldOuterParams).Last;
      (this->OldOuterParams).Last = (TheParser->OuterTemplateParams).Last;
      (TheParser->OuterTemplateParams).Last = ppNVar6;
                    /* Unresolved local var: Node * * __t@[???] */
      ppNVar6 = (this->OldOuterParams).Cap;
      (this->OldOuterParams).Cap = (TheParser->OuterTemplateParams).Cap;
      ppNVar8 = (TheParser->OuterTemplateParams).First;
      (TheParser->OuterTemplateParams).Cap = ppNVar6;
    }
    (TheParser->OuterTemplateParams).Last = ppNVar8;
    pAVar4 = TheParser;
  }
  (pAVar4->OuterTemplateParams).Last = ppNVar8;
  (pAVar4->TemplateParams).Last = ppPVar7;
  return;
}

