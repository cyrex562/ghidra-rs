
void __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::~AbstractManglingParser
          (AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
           *this)

{
  DefaultAllocator *pDVar1;
  ForwardTemplateReference **_Memory;
  PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,8> **_Memory_00;
  Node **ppNVar2;
  BlockMeta *pBVar3;
  BlockMeta *_Memory_01;
  DefaultAllocator *pDVar4;
  
  pDVar1 = &this->ASTAllocator;
  pBVar3 = (this->ASTAllocator).Alloc.BlockList;
  while (_Memory_01 = pBVar3, _Memory_01 != (BlockMeta *)0x0) {
    pBVar3 = _Memory_01->Next;
    (this->ASTAllocator).Alloc.BlockList = pBVar3;
    if (_Memory_01 != (BlockMeta *)pDVar1) {
      free(_Memory_01);
      pBVar3 = (this->ASTAllocator).Alloc.BlockList;
    }
  }
  (pDVar1->Alloc).InitialBuffer[0] = '\0';
  (pDVar1->Alloc).InitialBuffer[1] = '\0';
  (pDVar1->Alloc).InitialBuffer[2] = '\0';
  (pDVar1->Alloc).InitialBuffer[3] = '\0';
  (pDVar1->Alloc).InitialBuffer[4] = '\0';
  (pDVar1->Alloc).InitialBuffer[5] = '\0';
  (pDVar1->Alloc).InitialBuffer[6] = '\0';
  (pDVar1->Alloc).InitialBuffer[7] = '\0';
  pDVar4 = &this->ASTAllocator;
  (pDVar4->Alloc).InitialBuffer[8] = '\0';
  (pDVar4->Alloc).InitialBuffer[9] = '\0';
  (pDVar4->Alloc).InitialBuffer[10] = '\0';
  (pDVar4->Alloc).InitialBuffer[0xb] = '\0';
  (pDVar4->Alloc).InitialBuffer[0xc] = '\0';
  (pDVar4->Alloc).InitialBuffer[0xd] = '\0';
  (pDVar4->Alloc).InitialBuffer[0xe] = '\0';
  (pDVar4->Alloc).InitialBuffer[0xf] = '\0';
  (this->ASTAllocator).Alloc.BlockList = (BlockMeta *)pDVar1;
  _Memory = (this->ForwardTemplateRefs).First;
  if (_Memory != (this->ForwardTemplateRefs).Inline) {
    free(_Memory);
  }
  _Memory_00 = (this->TemplateParams).First;
  if (_Memory_00 != (this->TemplateParams).Inline) {
    free(_Memory_00);
  }
  ppNVar2 = (this->OuterTemplateParams).First;
  if (ppNVar2 != (this->OuterTemplateParams).Inline) {
    free(ppNVar2);
  }
  ppNVar2 = (this->Subs).First;
  if (ppNVar2 != (this->Subs).Inline) {
    free(ppNVar2);
  }
  ppNVar2 = (this->Names).First;
  if (ppNVar2 == (this->Names).Inline) {
    return;
  }
  free(ppNVar2);
  return;
}

