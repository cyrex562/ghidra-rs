
SaveTemplateParams * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::SaveTemplateParams::SaveTemplateParams
          (SaveTemplateParams *this,
          AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
          *param_1)

{
  PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **ppPVar1;
  Node **ppNVar2;
  PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **ppPVar3;
  SaveTemplateParams *pSVar4;
  Node **_Memory;
  Node **ppNVar5;
  Node **ppNVar6;
  
  this->Parser = param_1;
  ppPVar3 = (this->OldParams).Inline;
  (this->OldParams).First = ppPVar3;
  (this->OldParams).Last = ppPVar3;
  (this->OldParams).Cap =
       (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **)&this->OldOuterParams;
  (this->OldParams).Inline[0] =
       (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  (this->OldParams).Inline[1] =
       (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  (this->OldParams).Inline[2] =
       (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  (this->OldParams).Inline[3] =
       (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> *)0x0;
  ppNVar2 = (this->OldOuterParams).Inline;
  (this->OldOuterParams).First = ppNVar2;
  (this->OldOuterParams).Last = ppNVar2;
  (this->OldOuterParams).Cap = (Node **)(this + 1);
  (this->OldOuterParams).Inline[0] = (Node *)0x0;
  (this->OldOuterParams).Inline[1] = (Node *)0x0;
  (this->OldOuterParams).Inline[2] = (Node *)0x0;
  (this->OldOuterParams).Inline[3] = (Node *)0x0;
  (this->OldOuterParams).Inline[4] = (Node *)0x0;
  (this->OldOuterParams).Inline[5] = (Node *)0x0;
  (this->OldOuterParams).Inline[6] = (Node *)0x0;
  (this->OldOuterParams).Inline[7] = (Node *)0x0;
  ppPVar1 = (param_1->TemplateParams).First;
  pSVar4 = (SaveTemplateParams *)(param_1->TemplateParams).Inline;
  if ((SaveTemplateParams *)ppPVar1 == pSVar4) {
    memmoveFast((uchar *)ppPVar3,(uchar *)ppPVar1,
                (longlong)(param_1->TemplateParams).Last - (longlong)ppPVar1);
    pSVar4 = (SaveTemplateParams *)(param_1->TemplateParams).First;
    (this->OldParams).Last =
         (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **)
         (((longlong)(param_1->TemplateParams).Last - (longlong)pSVar4) + (longlong)ppPVar3);
    (param_1->TemplateParams).Last =
         (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **)pSVar4;
    _Memory = (this->OldOuterParams).First;
  }
  else {
    (this->OldParams).First = ppPVar1;
    ppPVar3 = (param_1->TemplateParams).Cap;
    (this->OldParams).Last = (param_1->TemplateParams).Last;
    (this->OldParams).Cap = ppPVar3;
    (param_1->TemplateParams).First =
         (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **)pSVar4;
    (param_1->TemplateParams).Last =
         (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **)pSVar4;
    (param_1->TemplateParams).Cap =
         (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **)
         &param_1->ForwardTemplateRefs;
    _Memory = ppNVar2;
  }
  ppNVar5 = (param_1->OuterTemplateParams).First;
  ppNVar6 = (param_1->OuterTemplateParams).Inline;
  if (ppNVar5 == ppNVar6) {
    if (_Memory != ppNVar2) {
      free(_Memory);
      (this->OldOuterParams).First = ppNVar2;
      (this->OldOuterParams).Last = ppNVar2;
      (this->OldOuterParams).Cap = (Node **)(this + 1);
      ppNVar5 = (param_1->OuterTemplateParams).First;
      _Memory = ppNVar2;
    }
    memmoveFast((uchar *)_Memory,(uchar *)ppNVar5,
                (longlong)(param_1->OuterTemplateParams).Last - (longlong)ppNVar5);
    ppNVar2 = (param_1->OuterTemplateParams).First;
    (this->OldOuterParams).Last =
         (Node **)((longlong)(param_1->OuterTemplateParams).Last +
                  ((longlong)(this->OldOuterParams).First - (longlong)ppNVar2));
    (param_1->OuterTemplateParams).Last = ppNVar2;
    param_1 = this->Parser;
    ppNVar6 = (param_1->OuterTemplateParams).First;
    pSVar4 = (SaveTemplateParams *)(param_1->TemplateParams).First;
  }
  else {
    (this->OldOuterParams).First = ppNVar5;
    if (_Memory == ppNVar2) {
      ppNVar2 = (param_1->OuterTemplateParams).Cap;
      (this->OldOuterParams).Last = (param_1->OuterTemplateParams).Last;
      (this->OldOuterParams).Cap = ppNVar2;
      (param_1->OuterTemplateParams).First = ppNVar6;
      (param_1->OuterTemplateParams).Last = ppNVar6;
      (param_1->OuterTemplateParams).Cap = (Node **)&param_1->TemplateParams;
    }
    else {
      (param_1->OuterTemplateParams).First = _Memory;
      ppNVar2 = (this->OldOuterParams).Last;
      (this->OldOuterParams).Last = (param_1->OuterTemplateParams).Last;
      (param_1->OuterTemplateParams).Last = ppNVar2;
      ppNVar2 = (this->OldOuterParams).Cap;
      (this->OldOuterParams).Cap = (param_1->OuterTemplateParams).Cap;
      (param_1->OuterTemplateParams).Cap = ppNVar2;
      ppNVar6 = (param_1->OuterTemplateParams).First;
      (param_1->OuterTemplateParams).Last = ppNVar6;
    }
  }
  (param_1->TemplateParams).Last =
       (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **)pSVar4;
  (param_1->OuterTemplateParams).Last = ppNVar6;
  return pSVar4;
}

