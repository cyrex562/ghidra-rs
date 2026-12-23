
void __thiscall
`anonymous_namespace'::itanium_demangle::
PODSmallVector<`anonymous_namespace'::itanium_demangle::Node_*,32>::push_back
          (PODSmallVector<_anonymous_namespace_::itanium_demangle::Node_*,32> *this,Node **param_1)

{
  Node **_Memory;
  Node *pNVar1;
  Node **ppNVar2;
  ulong64 uVar3;
  Node **ppNVar4;
  
  ppNVar4 = this->Last;
  if (ppNVar4 == this->Cap) {
    _Memory = this->First;
    uVar3 = (longlong)ppNVar4 - (longlong)_Memory;
    if (_Memory == this->Inline) {
      ppNVar2 = malloc(uVar3 * 2);
      if (ppNVar2 == (Node **)0x0) goto LAB_14003a85d;
      memmoveFast((uchar *)ppNVar2,(uchar *)_Memory,uVar3);
      this->First = ppNVar2;
    }
    else {
      ppNVar2 = realloc(_Memory,uVar3 * 2);
      this->First = ppNVar2;
      if (ppNVar2 == (Node **)0x0) {
LAB_14003a85d:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
    ppNVar4 = (Node **)((longlong)ppNVar2 + uVar3);
    this->Cap = ppNVar2 + ((longlong)uVar3 >> 2);
  }
  pNVar1 = *param_1;
  this->Last = ppNVar4 + 1;
  *ppNVar4 = pNVar1;
  return;
}

