//! The `circularqueue<_type>` template of `prettyprint.hh`.
//!
//! A fixed-size ring buffer used both as a queue (`push` / `pop_bottom`) and as a stack
//! (`push` / `pop`). Entries are addressed by their slot index ("reference"), which is stable until
//! the buffer is rebuilt by [`CircularQueue::expand`]; the pretty printer keeps such references in a
//! second queue. The index arithmetic is the C++ one, including its convention that an *empty*
//! queue and a completely *full* queue both satisfy [`CircularQueue::empty`] (the pretty printer
//! relies on that: it expands the queue exactly when a push leaves it looking empty).

/// A ring buffer of `max` slots.
#[derive(Clone, Debug)]
pub struct CircularQueue<T> {
    cache: Vec<T>,
    left: usize,
    right: usize,
    max: usize,
}

impl<T: Default + Clone> CircularQueue<T> {
    /// Construct an (empty) queue of `sz` slots (`circularqueue(int4 sz)`). `sz` must be at least 1.
    pub fn new(sz: usize) -> Self {
        let max = sz.max(1);
        CircularQueue {
            cache: vec![T::default(); max],
            left: 1 % max,
            right: 0,
            max,
        }
    }

    /// Establish a new number of slots and empty the queue (`setMax`).
    pub fn set_max(&mut self, sz: usize) {
        let sz = sz.max(1);
        if self.max != sz {
            self.max = sz;
            self.cache = vec![T::default(); sz];
        }
        self.left = 1 % sz;
        self.right = 0;
    }

    /// The number of slots (`getMax`).
    pub fn max(&self) -> usize {
        self.max
    }

    /// Grow the queue by `amount` slots, keeping its contents (`expand`).
    ///
    /// The queue is assumed to hold at least one element (a full queue counts as non-empty here).
    /// Afterwards the leftmost element is at reference 0, so references held elsewhere must be
    /// rebased by the caller.
    pub fn expand(&mut self, amount: usize) {
        let mut newcache = vec![T::default(); self.max + amount];
        let mut i = self.left;
        let mut j = 0;
        while i != self.right {
            newcache[j] = self.cache[i].clone();
            j += 1;
            i = (i + 1) % self.max;
        }
        newcache[j] = self.cache[i].clone(); // copy the rightmost
        self.left = 0;
        self.right = j;
        self.cache = newcache;
        self.max += amount;
    }

    /// Empty the queue (`clear`).
    pub fn clear(&mut self) {
        self.left = 1 % self.max;
        self.right = 0;
    }

    /// Does the queue look empty (`empty`)? Also true of a completely full queue.
    pub fn empty(&self) -> bool {
        self.left == (self.right + 1) % self.max
    }

    /// The reference of the last object (`topref`).
    pub fn topref(&self) -> usize {
        self.right
    }

    /// The reference of the first object (`bottomref`).
    pub fn bottomref(&self) -> usize {
        self.left
    }

    /// The object with the given reference (`ref`).
    pub fn get(&self, r: usize) -> &T {
        &self.cache[r]
    }

    /// The object with the given reference, mutably (`ref`).
    pub fn get_mut(&mut self, r: usize) -> &mut T {
        &mut self.cache[r]
    }

    /// The last object (`top`).
    pub fn top(&self) -> &T {
        &self.cache[self.right]
    }

    /// The last object, mutably (`top`).
    pub fn top_mut(&mut self) -> &mut T {
        &mut self.cache[self.right]
    }

    /// The first object (`bottom`).
    pub fn bottom(&self) -> &T {
        &self.cache[self.left]
    }

    /// Push a new object slot (`push`) and return it. The slot holds whatever an earlier push left
    /// in it, exactly as the C++ array does.
    pub fn push(&mut self) -> &mut T {
        self.right = (self.right + 1) % self.max;
        &mut self.cache[self.right]
    }

    /// Pop the last object (`pop`). The returned slot stays valid until the next push.
    pub fn pop(&mut self) -> &mut T {
        let tmp = self.right;
        self.right = (self.right + self.max - 1) % self.max;
        &mut self.cache[tmp]
    }

    /// Pop the first object (`popbottom`). The returned slot stays valid until it is overwritten.
    pub fn pop_bottom(&mut self) -> &mut T {
        let tmp = self.left;
        self.left = (self.left + 1) % self.max;
        &mut self.cache[tmp]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_new_queue_is_empty_and_fifo_order_holds() {
        let mut q: CircularQueue<i32> = CircularQueue::new(4);
        assert!(q.empty());
        *q.push() = 10;
        *q.push() = 20;
        *q.push() = 30;
        assert!(!q.empty());
        assert_eq!((*q.bottom(), *q.top()), (10, 30));
        assert_eq!(*q.pop_bottom(), 10);
        assert_eq!(*q.pop_bottom(), 20);
        assert_eq!(*q.pop_bottom(), 30);
        assert!(q.empty());
    }

    #[test]
    fn the_queue_works_as_a_stack() {
        let mut q: CircularQueue<i32> = CircularQueue::new(5);
        *q.push() = 1;
        *q.push() = 2;
        assert_eq!(*q.pop(), 2);
        assert_eq!(*q.top(), 1);
        assert_eq!(*q.pop(), 1);
        assert!(q.empty());
    }

    #[test]
    fn indices_wrap_around_the_ring() {
        let mut q: CircularQueue<i32> = CircularQueue::new(3);
        for round in 0..10 {
            *q.push() = round;
            *q.push() = round + 100;
            assert_eq!(*q.pop_bottom(), round);
            assert_eq!(*q.pop_bottom(), round + 100);
            assert!(q.empty());
        }
    }

    #[test]
    fn a_full_queue_looks_empty_and_expand_keeps_its_contents() {
        let mut q: CircularQueue<i32> = CircularQueue::new(3);
        *q.push() = 0;
        q.pop_bottom(); // rotate so that the contents wrap
        *q.push() = 1;
        *q.push() = 2;
        *q.push() = 3;
        // 3 elements in 3 slots: the C++ ambiguity
        assert!(q.empty());
        q.expand(2);
        assert_eq!(q.max(), 5);
        assert_eq!(q.bottomref(), 0);
        assert!(!q.empty());
        assert_eq!(*q.pop_bottom(), 1);
        assert_eq!(*q.pop_bottom(), 2);
        assert_eq!(*q.pop_bottom(), 3);
        assert!(q.empty());
    }

    #[test]
    fn references_address_slots_and_set_max_empties() {
        let mut q: CircularQueue<i32> = CircularQueue::new(4);
        *q.push() = 7;
        *q.push() = 8;
        let r = q.topref();
        *q.get_mut(r) += 1;
        assert_eq!(*q.get(r), 9);
        q.set_max(6);
        assert_eq!(q.max(), 6);
        assert!(q.empty());
        *q.push() = 1;
        q.clear();
        assert!(q.empty());
    }
}
