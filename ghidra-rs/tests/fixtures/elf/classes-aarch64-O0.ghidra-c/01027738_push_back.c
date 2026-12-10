
/* DWARF original prototype: void
   push_back(PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32UL> * this, Node * *
   Elem) */

void __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32UL>::push_back
          (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_32UL> *this,Node **Elem)

{
  Node **__dest;
  Node **ppNVar1;
  size_t __n;
  Node **__src;
  
  ppNVar1 = this->Last;
  if (ppNVar1 == this->Cap) {
    __src = this->First;
    __n = (long)ppNVar1 - (long)__src;
                    /* Unresolved local var: size_t S@[???] */
    if (__src == this->Inline) {
                    /* Unresolved local var: Node * * Tmp@[???] */
      __dest = malloc(__n * 2);
      if (__dest == (Node **)0x0) goto LAB_010277ec;
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???]
                       Unresolved local var: size_t __count@[???] */
      memmove(__dest,__src,__n);
      this->First = __dest;
    }
    else {
      __dest = realloc(__src,__n * 2);
      this->First = __dest;
      if (__dest == (Node **)0x0) {
LAB_010277ec:
                    /* WARNING: Subroutine does not return */
        abort();
      }
    }
    ppNVar1 = (Node **)((long)__dest + __n);
    this->Cap = __dest + ((long)__n >> 2);
  }
  *ppNVar1 = *Elem;
  this->Last = ppNVar1 + 1;
  return;
}

