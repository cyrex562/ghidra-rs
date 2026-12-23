
NodeArray * __thiscall
`anonymous_namespace'::itanium_demangle::
AbstractManglingParser<`anonymous_namespace'::itanium_demangle::ManglingParser<`anonymous_namespace'::DefaultAllocator>,`anonymous_namespace'::DefaultAllocator>
::popTrailingNodeArray
          (AbstractManglingParser<_anonymous_namespace_::itanium_demangle::ManglingParser<_anonymous_namespace_::DefaultAllocator>,_anonymous_namespace_::DefaultAllocator>
           *this,NodeArray *__return_storage_ptr__,ulong64 param_1)

{
  Node **ppNVar1;
  Node *pNVar2;
  longlong *plVar3;
  Node *pNVar4;
  longlong lVar5;
  uint uVar6;
  ulonglong uVar7;
  ulong64 uVar8;
  
  ppNVar1 = __return_storage_ptr__[1].Elements;
  uVar8 = __return_storage_ptr__[1].NumElements - (longlong)(ppNVar1 + (int)param_1);
  uVar6 = (int)uVar8 + 0xfU & 0xfffffff0;
  uVar7 = (ulonglong)uVar6;
  pNVar2 = (Node *)__return_storage_ptr__[0x133].Elements;
  lVar5 = *(longlong *)&pNVar2->K;
  pNVar4 = pNVar2;
  if (0xfef < uVar7 + lVar5) {
    if (0xff0 < uVar6) {
      plVar3 = malloc(uVar7 + 0x10);
      if (plVar3 == (longlong *)0x0) {
LAB_14003aa1c:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *plVar3 = pNVar2->_padding_;
      plVar3[1] = 0;
      pNVar2->_padding_ = (longlong)plVar3;
      goto LAB_14003a9e0;
    }
    pNVar4 = malloc(0x1000);
    if (pNVar4 == (Node *)0x0) goto LAB_14003aa1c;
    *(Node **)pNVar4 = pNVar2;
    *(Node **)((longlong)pNVar4 + 8) = (Node *)0x0;
    __return_storage_ptr__[0x133].Elements = (Node **)pNVar4;
    lVar5 = 0;
  }
  *(Node **)((longlong)pNVar4 + 8) = (Node *)(uVar7 + lVar5);
  plVar3 = (longlong *)(lVar5 + (longlong)pNVar4);
LAB_14003a9e0:
  memmoveFast((uchar *)(plVar3 + 2),(uchar *)(ppNVar1 + (int)param_1),uVar8);
  this->First = (char *)(plVar3 + 2);
  this->Last = (char *)((longlong)uVar8 >> 3);
  __return_storage_ptr__[1].NumElements = (ulong64)(__return_storage_ptr__[1].Elements + param_1);
  return (NodeArray *)this;
}

