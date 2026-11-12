const filterChips = document.querySelectorAll('.filter-chip');
const featureCards = document.querySelectorAll('.feature-card');
const searchInput = document.getElementById('feature-filter');

function updateVisibleFeatures() {
  const activeFilter = document.querySelector('.filter-chip.is-active')?.dataset.filter || 'all';
  const query = searchInput.value.trim().toLowerCase();

  featureCards.forEach((card) => {
    const tags = card.dataset.tags || '';
    const text = card.textContent.toLowerCase();
    const matchesFilter =
      activeFilter === 'all' ||
      tags.includes(activeFilter) ||
      text.includes(activeFilter.replace('-', ' '));
    const matchesQuery = !query || text.includes(query) || tags.includes(query);

    card.classList.toggle('is-hidden', !(matchesFilter && matchesQuery));
  });
}

filterChips.forEach((chip) => {
  chip.addEventListener('click', () => {
    filterChips.forEach((button) => button.classList.toggle('is-active', button === chip));
    updateVisibleFeatures();
  });
});

searchInput.addEventListener('input', updateVisibleFeatures);
updateVisibleFeatures();
